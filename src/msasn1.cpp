/*
 * msasn1.dll: Windows MSASN1 BER/DER/CER encoding & decoding runtime.
 *
 * Implements module/encoder/decoder/world lifecycle, option management,
 * tracked memory allocation, BER/DER/CER primitive encoders and decoders,
 * explicit tagging, indefinite-length decoding, DER SET OF canonical block
 * sorting, arbitrary-precision two's-complement integer (ASN1intx_t) helpers,
 * and comparison/free routines matching Windows msasn1.h / msber.h ABI.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/code_ptr.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/retire_drain.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <pthread.h>
#include <string>
#include <unordered_set>
#include <vector>
#include <new>

namespace {

/* ---- MSASN1 ABI types (pshpack8.h / msasn1.h) ---- */
using ASN1uint8_t   = uint8_t;
using ASN1int8_t    = int8_t;
using ASN1uint16_t  = uint16_t;
using ASN1int16_t   = int16_t;
using ASN1uint32_t  = uint32_t;
using ASN1int32_t   = int32_t;
using ASN1octet_t   = uint8_t;
using ASN1bool_t    = uint8_t;
using ASN1char_t    = char;
using ASN1char16_t  = uint16_t;
using ASN1char32_t  = uint32_t;
using ASN1magic_t   = uint32_t;
using ASN1error_e   = int32_t;
using ASN1encodingrule_e = uint32_t;
using ASN1option_e  = uint32_t;
using ASN1blocktype_e = uint32_t;

using ASN1ztcharstring_t   = ASN1char_t *;
using ASN1ztchar16string_t = ASN1char16_t *;
using ASN1ztchar32string_t = ASN1char32_t *;
using ASN1objectdescriptor_t = ASN1ztcharstring_t;

constexpr ASN1magic_t ASN1_ENC_MAGIC = 0x44434E45u; /* "ENCD" */
constexpr ASN1magic_t ASN1_DEC_MAGIC = 0x44434544u; /* "DECD" */

constexpr ASN1error_e ASN1_SUCCESS_        = 0;
constexpr ASN1error_e ASN1_WRN_NOEOD_      = 1002;
constexpr ASN1error_e ASN1_ERR_INTERNAL_   = -1001;
constexpr ASN1error_e ASN1_ERR_EOD_        = -1002;
constexpr ASN1error_e ASN1_ERR_CORRUPT_    = -1003;
constexpr ASN1error_e ASN1_ERR_LARGE_      = -1004;
constexpr ASN1error_e ASN1_ERR_CONSTRAINT_ = -1005;
constexpr ASN1error_e ASN1_ERR_MEMORY_     = -1006;
constexpr ASN1error_e ASN1_ERR_OVERFLOW_   = -1007;
constexpr ASN1error_e ASN1_ERR_BADPDU_     = -1008;
constexpr ASN1error_e ASN1_ERR_BADARGS_    = -1009;
constexpr ASN1error_e ASN1_ERR_BADREAL_    = -1010;
constexpr ASN1error_e ASN1_ERR_BADTAG_     = -1011;
constexpr ASN1error_e ASN1_ERR_CHOICE_     = -1012;
constexpr ASN1error_e ASN1_ERR_RULE_       = -1013;
constexpr ASN1error_e ASN1_ERR_UTF8_       = -1014;
constexpr ASN1error_e ASN1_ERR_PDU_TYPE_   = -1051;
constexpr ASN1error_e ASN1_ERR_NYI_        = -1052;

constexpr ASN1encodingrule_e ASN1_PER_RULE_ALIGNED_   = 0x0001u;
constexpr ASN1encodingrule_e ASN1_PER_RULE_UNALIGNED_ = 0x0002u;
constexpr ASN1encodingrule_e ASN1_PER_RULE_           = 0x0003u;
constexpr ASN1encodingrule_e ASN1_BER_RULE_BER_       = 0x0100u;
constexpr ASN1encodingrule_e ASN1_BER_RULE_CER_       = 0x0200u;
constexpr ASN1encodingrule_e ASN1_BER_RULE_DER_       = 0x0400u;
constexpr ASN1encodingrule_e ASN1_BER_RULE_           = 0x0700u;

constexpr ASN1uint32_t ASN1ENCODE_APPEND_         = 0x00000001u;
constexpr ASN1uint32_t ASN1ENCODE_REUSEBUFFER_    = 0x00000004u;
constexpr ASN1uint32_t ASN1ENCODE_SETBUFFER_      = 0x00000008u;
constexpr ASN1uint32_t ASN1ENCODE_ALLOCATEBUFFER_ = 0x00000010u;

constexpr ASN1uint32_t ASN1DECODE_APPENDED_       = 0x00000001u;
constexpr ASN1uint32_t ASN1DECODE_REWINDBUFFER_   = 0x00000004u;
constexpr ASN1uint32_t ASN1DECODE_SETBUFFER_      = 0x00000008u;
constexpr ASN1uint32_t ASN1DECODE_AUTOFREEBUFFER_ = 0x00000010u;

constexpr ASN1uint32_t ASN1DECFREE_NON_PDU_ID_    = 0xFFFFFFFFu;

constexpr ASN1option_e ASN1OPT_CHANGE_RULE_            = 0x101u;
constexpr ASN1option_e ASN1OPT_GET_RULE_               = 0x201u;
constexpr ASN1option_e ASN1OPT_NOT_REUSE_BUFFER_       = 0x301u;
constexpr ASN1option_e ASN1OPT_REWIND_BUFFER_          = 0x302u;
constexpr ASN1option_e ASN1OPT_SET_DECODED_BUFFER_     = 0x501u;
constexpr ASN1option_e ASN1OPT_DEL_DECODED_BUFFER_     = 0x502u;
constexpr ASN1option_e ASN1OPT_GET_DECODED_BUFFER_SIZE_= 0x601u;

constexpr size_t MAX_OID_ARCS   = 128u;

#pragma pack(push, 8)

struct ASN1intx_t {
    ASN1uint32_t length;
    ASN1octet_t *value;
};

struct ASN1octetstring_t {
    ASN1uint32_t length;
    ASN1octet_t *value;
};

struct ASN1bitstring_t {
    ASN1uint32_t length;
    ASN1octet_t *value;
};

struct ASN1charstring_t {
    ASN1uint32_t length;
    ASN1char_t *value;
};

struct ASN1char16string_t {
    ASN1uint32_t length;
    ASN1char16_t *value;
};

struct ASN1char32string_t {
    ASN1uint32_t length;
    ASN1char32_t *value;
};

struct ASN1wstring_t {
    ASN1uint32_t length;
    WCHAR *value;
};

struct ASN1objectidentifier_s {
    ASN1objectidentifier_s *next;
    ASN1uint32_t value;
};
using ASN1objectidentifier_t = ASN1objectidentifier_s *;

struct ASN1objectidentifier2_t {
    ASN1uint16_t count;
    ASN1uint32_t value[16];
};

struct ASN1encodedOID_t {
    ASN1uint16_t length;
    ASN1octet_t *value;
};

struct ASN1stringtableentry_t {
    ASN1char32_t lower;
    ASN1char32_t upper;
    ASN1uint32_t value;
};

struct ASN1stringtable_t {
    ASN1uint32_t length;
    ASN1stringtableentry_t *values;
};

struct ASN1generalizedtime_t {
    ASN1uint16_t year;
    ASN1uint8_t month;
    ASN1uint8_t day;
    ASN1uint8_t hour;
    ASN1uint8_t minute;
    ASN1uint8_t second;
    ASN1uint16_t millisecond;
    ASN1bool_t universal;
    ASN1int16_t diff;
};

struct ASN1utctime_t {
    ASN1uint8_t year;
    ASN1uint8_t month;
    ASN1uint8_t day;
    ASN1uint8_t hour;
    ASN1uint8_t minute;
    ASN1uint8_t second;
    ASN1bool_t universal;
    ASN1int16_t diff;
};

struct ASN1open_t {
    ASN1uint32_t length;
    union {
        void *encoded;
        void *value;
    };
};

struct ASN1real_t {
    int32_t type;
    ASN1intx_t mantissa;
    ASN1uint32_t base;
    ASN1intx_t exponent;
};

struct ASN1external_t {
    ASN1octet_t o[1];
    struct {
        ASN1uint8_t o;
        union {
            ASN1objectidentifier_t syntax;
            ASN1uint32_t presentation_context_id;
            struct {
                ASN1uint32_t presentation_context_id;
                ASN1objectidentifier_t transfer_syntax;
            } context_negotiation;
        } u;
    } identification;
    ASN1objectdescriptor_t data_value_descriptor;
    struct {
        ASN1uint8_t o;
        union {
            ASN1open_t notation;
            ASN1bitstring_t encoded;
        } u;
    } data_value;
};

struct ASN1embeddedpdv_t {
    struct {
        ASN1uint8_t o;
        union {
            struct {
                ASN1objectidentifier_t abstract;
                ASN1objectidentifier_t transfer;
            } syntaxes;
            ASN1objectidentifier_t syntax;
            ASN1uint32_t presentation_context_id;
            struct {
                ASN1uint32_t presentation_context_id;
                ASN1objectidentifier_t transfer_syntax;
            } context_negotiation;
            ASN1objectidentifier_t transfer_syntax;
        } u;
    } identification;
    struct {
        ASN1uint8_t o;
        union {
            ASN1open_t notation;
            ASN1bitstring_t encoded;
        } u;
    } data_value;
};

struct ASN1characterstring_t {
    struct {
        ASN1uint8_t o;
        union {
            struct {
                ASN1objectidentifier_t abstract;
                ASN1objectidentifier_t transfer;
            } syntaxes;
            ASN1objectidentifier_t syntax;
            ASN1uint32_t presentation_context_id;
            struct {
                ASN1uint32_t presentation_context_id;
                ASN1objectidentifier_t transfer_syntax;
            } context_negotiation;
            ASN1objectidentifier_t transfer_syntax;
        } u;
    } identification;
    struct {
        ASN1uint8_t o;
        union {
            ASN1open_t notation;
            ASN1octetstring_t encoded;
        } u;
    } data_value;
};

struct ASN1encoding_s;
struct ASN1decoding_s;
using ASN1encoding_t = ASN1encoding_s *;
using ASN1decoding_t = ASN1decoding_s *;

using ASN1PerEncFun_t = ASN1int32_t (WINAPI *)(ASN1encoding_t enc, void *data);
using ASN1PerDecFun_t = ASN1int32_t (WINAPI *)(ASN1decoding_t dec, void *data);
using ASN1BerEncFun_t = ASN1int32_t (WINAPI *)(ASN1encoding_t enc, ASN1uint32_t tag, void *data);
using ASN1BerDecFun_t = ASN1int32_t (WINAPI *)(ASN1decoding_t dec, ASN1uint32_t tag, void *data);
using ASN1GenericFun_t = void (WINAPI *)(void);
using ASN1FreeFun_t = void (WINAPI *)(void *data);

struct ASN1PerFunArr_t {
    const ASN1PerEncFun_t *apfnEncoder;
    const ASN1PerDecFun_t *apfnDecoder;
};

struct ASN1BerFunArr_t {
    const ASN1BerEncFun_t *apfnEncoder;
    const ASN1BerDecFun_t *apfnDecoder;
};

struct ASN1module_s {
    ASN1magic_t nModuleName;
    ASN1encodingrule_e eRule;
    ASN1uint32_t dwFlags;
    ASN1uint32_t cPDUs;
    const ASN1FreeFun_t *apfnFreeMemory;
    const ASN1uint32_t *acbStructSize;
    union {
        ASN1PerFunArr_t PER;
        ASN1BerFunArr_t BER;
    };
};
using ASN1module_t = ASN1module_s *;

struct ASN1encoding_s {
    ASN1magic_t magic;
    ASN1uint32_t version;
    ASN1module_t module;
    ASN1octet_t *buf;
    ASN1uint32_t size;
    ASN1uint32_t len;
    ASN1error_e err;
    ASN1uint32_t bit;
    ASN1octet_t *pos;
    ASN1uint32_t cbExtraHeader;
    ASN1encodingrule_e eRule;
    ASN1uint32_t dwFlags;
};

struct ASN1decoding_s {
    ASN1magic_t magic;
    ASN1uint32_t version;
    ASN1module_t module;
    ASN1octet_t *buf;
    ASN1uint32_t size;
    ASN1uint32_t len;
    ASN1error_e err;
    ASN1uint32_t bit;
    ASN1octet_t *pos;
    ASN1encodingrule_e eRule;
    ASN1uint32_t dwFlags;
};

struct ASN1optionparam_t {
    ASN1option_e eOption;
    union {
        ASN1encodingrule_e eRule;
        ASN1uint32_t cbRequiredDecodedBufSize;
        struct {
            ASN1octet_t *pbBuf;
            ASN1uint32_t cbBufSize;
        } Buffer;
    };
};

#pragma pack(pop)

static_assert(sizeof(ASN1objectidentifier2_t) == 68, "ASN1objectidentifier2_t size");
static_assert(sizeof(ASN1generalizedtime_t) == 14, "ASN1generalizedtime_t size");
static_assert(sizeof(ASN1utctime_t) == 10, "ASN1utctime_t size");
static_assert(sizeof(ASN1module_s) == (TT_64 ? 48 : 32), "ASN1module_s size");
static_assert(sizeof(ASN1encoding_s) == (TT_64 ? 64 : 48), "ASN1encoding_s size");
static_assert(sizeof(ASN1decoding_s) == (TT_64 ? 56 : 44), "ASN1decoding_s size");
static_assert(sizeof(ASN1optionparam_t) == (TT_64 ? 24 : 12), "ASN1optionparam_t size");

/* Internal extended module/encoder/decoder wrappers (public struct at offset 0!) */
struct ModuleImpl {
    ASN1module_s pub;
    ASN1uint32_t cpdus;
    ASN1BerEncFun_t *ber_enc;
    ASN1BerDecFun_t *ber_dec;
    ASN1FreeFun_t *free_fns;
    ASN1uint32_t *struct_sizes;
};
static_assert(offsetof(ModuleImpl, pub) == 0, "ModuleImpl::pub must be at offset 0");

struct EncoderImpl {
    ASN1encoding_s pub;
    ASN1encoding_t parent;
    bool owns_buf;
    bool fixed_buf;
    uint32_t pins;
    bool closing;
    bool close_free_buf;
    bool buf_reap_claimed;
    EncoderImpl *next_retired;
};
static_assert(offsetof(EncoderImpl, pub) == 0, "EncoderImpl::pub must be at offset 0");

struct DecoderImpl {
    ASN1decoding_s pub;
    ASN1decoding_t parent;
    bool owns_buf;
    uint32_t pins;
    bool closing;
    bool buf_reap_claimed;
    DecoderImpl *next_retired;
    ASN1octet_t *decoded_buf;
    ASN1uint32_t decoded_cap;
    ASN1uint32_t decoded_used;
    ASN1uint32_t depth;
    const ASN1octet_t **limit_stack;
    ASN1uint32_t limit_depth;
    ASN1uint32_t limit_cap;
};
static_assert(offsetof(DecoderImpl, pub) == 0, "DecoderImpl::pub must be at offset 0");

struct CerBlock {
    ASN1encoding_t parent;
    ASN1blocktype_e type;
    std::vector<tt::TryBuf> elements;
    EncoderImpl *cur;
};

struct WorldImpl {
    ASN1magic_t magic;
    ASN1module_t module;
    ASN1encoding_t enc;
    ASN1decoding_t dec;
};

struct EncPinGuard {
    EncoderImpl *impl;
    bool allocated_here;
    ASN1octet_t *buf_to_free;
    EncPinGuard *next_retired;
    bool buf_reap_claimed = false;
};

/* ---- Tracked allocation & object registries ---- */
pthread_mutex_t g_asn1_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_allocs;
std::unordered_set<ASN1module_t> g_modules;
std::unordered_set<EncoderImpl *> g_encoders;
std::unordered_set<DecoderImpl *> g_decoders;
std::unordered_set<CerBlock *> g_blocks;
std::unordered_set<WorldImpl *> g_worlds;
EncPinGuard *g_retired_enc_guards = nullptr;
EncoderImpl *g_retired_encoders = nullptr;
DecoderImpl *g_retired_decoders = nullptr;

void reap_retired_asn1();
TT_RETIRE_DRAIN_HOOK(g_msasn1_drain_hook, reap_retired_asn1)

void reap_retired_asn1()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_enc_guards, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_retired_encoders, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_retired_decoders, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_msasn1_drain_hook);
        return;
    }
    tt::UnwindUndo guards_u(nullptr, [](void *p) {
        auto *rem = static_cast<EncPinGuard *>(p);
        if (!rem) return;
        EncPinGuard *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        {
            tt::PlainLock l(g_asn1_lock);
            tail->next_retired = g_retired_enc_guards;
            __atomic_store_n(&g_retired_enc_guards, rem, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_msasn1_drain_hook);
    }, /*at_end=*/true);
    tt::UnwindUndo encs_u(nullptr, [](void *p) {
        auto *rem = static_cast<EncoderImpl *>(p);
        if (!rem) return;
        EncoderImpl *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        {
            tt::PlainLock l(g_asn1_lock);
            tail->next_retired = g_retired_encoders;
            __atomic_store_n(&g_retired_encoders, rem, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_msasn1_drain_hook);
    }, /*at_end=*/true);
    tt::UnwindUndo decs_u(nullptr, [](void *p) {
        auto *rem = static_cast<DecoderImpl *>(p);
        if (!rem) return;
        DecoderImpl *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        {
            tt::PlainLock l(g_asn1_lock);
            tail->next_retired = g_retired_decoders;
            __atomic_store_n(&g_retired_decoders, rem, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_msasn1_drain_hook);
    }, /*at_end=*/true);
    EncPinGuard *guards = nullptr;
    EncoderImpl *encs = nullptr;
    DecoderImpl *decs = nullptr;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        guards = g_retired_enc_guards;
        __atomic_store_n(&g_retired_enc_guards, nullptr, __ATOMIC_RELEASE);
        encs = g_retired_encoders;
        __atomic_store_n(&g_retired_encoders, nullptr, __ATOMIC_RELEASE);
        decs = g_retired_decoders;
        __atomic_store_n(&g_retired_decoders, nullptr, __ATOMIC_RELEASE);
        guards_u.held(guards);
        encs_u.held(encs);
        decs_u.held(decs);
        for (EncPinGuard *g = guards; g; g = g->next_retired) {
            if (g->buf_reap_claimed) continue;
            if (g->buf_to_free) {
                auto it = g_allocs.find(g->buf_to_free);
                if (it != g_allocs.end()) g_allocs.erase(it);
                else g->buf_to_free = nullptr;
            }
            g->buf_reap_claimed = true;
        }
        for (EncoderImpl *e = encs; e; e = e->next_retired) {
            if (e->buf_reap_claimed) continue;
            if (e->close_free_buf && e->owns_buf && e->pub.buf) {
                auto it = g_allocs.find(e->pub.buf);
                if (it != g_allocs.end()) g_allocs.erase(it);
                else e->pub.buf = nullptr;
                e->owns_buf = false;
            } else {
                e->pub.buf = nullptr;
            }
            e->buf_reap_claimed = true;
        }
        for (DecoderImpl *d = decs; d; d = d->next_retired) {
            if (d->buf_reap_claimed) continue;
            if ((d->pub.dwFlags & ASN1DECODE_AUTOFREEBUFFER_) && d->pub.buf) {
                auto it = g_allocs.find(d->pub.buf);
                if (it != g_allocs.end()) g_allocs.erase(it);
                else d->pub.buf = nullptr;
            } else {
                d->pub.buf = nullptr;
            }
            d->buf_reap_claimed = true;
        }
    }
    while (guards) {
        EncPinGuard *cur = guards;
        {
            tt::NoStop ns;
            guards = cur->next_retired;
            guards_u.held(guards);
            cur->next_retired = nullptr;
        }
        if (cur->buf_to_free) free(cur->buf_to_free);
        delete cur;
    }
    while (encs) {
        EncoderImpl *cur = encs;
        {
            tt::NoStop ns;
            encs = cur->next_retired;
            encs_u.held(encs);
            cur->next_retired = nullptr;
        }
        if (cur->pub.buf) free(cur->pub.buf);
        cur->pub.magic = 0;
        free(cur);
    }
    while (decs) {
        DecoderImpl *cur = decs;
        {
            tt::NoStop ns;
            decs = cur->next_retired;
            decs_u.held(decs);
            cur->next_retired = nullptr;
        }
        if (cur->pub.buf) free(cur->pub.buf);
        free(cur->limit_stack);
        cur->pub.magic = 0;
        free(cur);
    }
    decs_u.end();
    encs_u.end();
    guards_u.end();
}

void *tracked_alloc(size_t n)
{
    if (n && !tt::can_alloc_hw(n)) return nullptr;
    size_t sz = n ? n : 1u;
    void *p = calloc(1, sz);
    if (!p) return nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (tt::try_hash_insert_probe(g_allocs)) {
            g_allocs.insert(p);
            ok = true;
        }
    }
    if (!ok) { free(p); return nullptr; }
    return p;
}

void *tracked_realloc(void *ptr, size_t n)
{
    if (n && !tt::can_alloc_hw(n)) return nullptr;
    if (!ptr) return tracked_alloc(n);
    size_t sz = n ? n : 1u;
    tt::SysvScopedLock l(g_asn1_lock);
    auto it = g_allocs.find(ptr);
    if (it == g_allocs.end()) return nullptr;
    void *np = realloc(ptr, sz);
    if (!np) return nullptr;
    if (np != ptr) {
        auto nh = g_allocs.extract(it);
        nh.value() = np;
        g_allocs.insert(std::move(nh));
    }
    return np;
}

[[gnu::noinline]] void tracked_free_nonnull(void *ptr)
{
    bool owned = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        auto it = g_allocs.find(ptr);
        if (it != g_allocs.end()) {
            g_allocs.erase(it);
            owned = true;
        }
    }
    if (owned) free(ptr);
}
inline void tracked_free(void *ptr) { if (ptr) tracked_free_nonnull(ptr); }

[[gnu::noinline]] bool valid_enc_nonnull(ASN1encoding_t enc)
{
    tt::SysvScopedLock l(g_asn1_lock);
    return g_encoders.find((EncoderImpl *)enc) != g_encoders.end() && enc->magic == ASN1_ENC_MAGIC;
}
inline bool valid_enc(ASN1encoding_t enc) { if (__builtin_expect(!enc, 0)) return false; return valid_enc_nonnull(enc); }

[[gnu::noinline]] bool valid_dec_nonnull(ASN1decoding_t dec)
{
    tt::SysvScopedLock l(g_asn1_lock);
    return g_decoders.find((DecoderImpl *)dec) != g_decoders.end() && dec->magic == ASN1_DEC_MAGIC;
}
inline bool valid_dec(ASN1decoding_t dec) { if (__builtin_expect(!dec, 0)) return false; return valid_dec_nonnull(dec); }

bool valid_mod(ASN1module_t mod)
{
    if (!mod) return false;
    tt::SysvScopedLock l(g_asn1_lock);
    return g_modules.find(mod) != g_modules.end();
}

/* ---- Error helpers ---- */
inline ASN1error_e enc_set_err(ASN1encoding_t enc, ASN1error_e err)
{
    if (enc && valid_enc(enc)) enc->err = err;
    return err;
}

inline ASN1error_e dec_set_err(ASN1decoding_t dec, ASN1error_e err)
{
    if (dec && valid_dec(dec)) dec->err = err;
    return err;
}

inline int enc_fail(ASN1encoding_t enc, ASN1error_e err)
{
    enc_set_err(enc, err);
    return 0;
}

inline int dec_fail(ASN1decoding_t dec, ASN1error_e err)
{
    dec_set_err(dec, err);
    return 0;
}

/* ---- Encoder buffer management ---- */
bool enc_ensure(ASN1encoding_t enc, size_t need)
{
    if (!valid_enc(enc)) return false;
    auto *impl = (EncoderImpl *)enc;
    if (need > UINT32_MAX) { enc->err = ASN1_ERR_OVERFLOW_; return false; }

    size_t used = 0;
    if (enc->buf) {
        if (!enc->pos || enc->pos < enc->buf || (size_t)(enc->pos - enc->buf) > enc->size) {
            enc->err = ASN1_ERR_CORRUPT_;
            return false;
        }
        used = (size_t)(enc->pos - enc->buf);
    }

    size_t req = 0;
    if (!tt::checked_add(used, need, &req) || req > UINT32_MAX) {
        enc->err = ASN1_ERR_OVERFLOW_;
        return false;
    }

    if (enc->buf && req <= enc->size) return true;

    if (impl->fixed_buf) {
        enc->err = ASN1_ERR_OVERFLOW_;
        return false;
    }

    size_t new_cap = enc->size ? (size_t)enc->size : 256u;
    while (new_cap < req) {
        size_t doubled = 0;
        if (!tt::checked_mul<size_t>(new_cap, 2u, &doubled) || doubled > UINT32_MAX) {
            new_cap = UINT32_MAX;
            break;
        }
        new_cap = doubled;
    }
    if (new_cap < req) { enc->err = ASN1_ERR_OVERFLOW_; return false; }

    auto alloc_buf = [&](size_t cap) -> ASN1octet_t * {
        if (enc->buf && impl->owns_buf) return (ASN1octet_t *)tracked_realloc(enc->buf, cap);
        auto *p = (ASN1octet_t *)tracked_alloc(cap);
        if (p && enc->buf && used) memcpy(p, enc->buf, used);
        return p;
    };
    ASN1octet_t *nbuf = alloc_buf(new_cap);
    if (!nbuf && new_cap > req) {
        new_cap = req;
        nbuf = alloc_buf(new_cap);
    }
    if (!nbuf) { enc->err = ASN1_ERR_MEMORY_; return false; }
    enc->buf = nbuf;
    enc->pos = nbuf + used;
    enc->size = (ASN1uint32_t)new_cap;
    impl->owns_buf = true;
    return true;
}

bool enc_put_byte(ASN1encoding_t enc, uint8_t b)
{
    if (!enc_ensure(enc, 1)) return false;
    *enc->pos++ = b;
    enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
    return true;
}

bool enc_put_bytes(ASN1encoding_t enc, const void *src, size_t n)
{
    if (!n) return true;
    if (!src || !enc_ensure(enc, n)) return false;
    memcpy(enc->pos, src, n);
    enc->pos += n;
    enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
    return true;
}

/* ---- Decoder bounds helpers ---- */
const ASN1octet_t *dec_end(ASN1decoding_t dec)
{
    auto *impl = (DecoderImpl *)dec;
    const ASN1octet_t *e = dec->buf + dec->size;
    if (impl->limit_depth > 0) {
        const ASN1octet_t *lim = impl->limit_stack[impl->limit_depth - 1u];
        if (lim && lim < e) e = lim;
    }
    return e;
}

bool dec_limit_push(DecoderImpl *impl, const ASN1octet_t *lim)
{
    const ASN1octet_t *cur_end = dec_end(&impl->pub);
    const ASN1octet_t *eff = (lim && lim < cur_end) ? lim : cur_end;
    if (impl->limit_depth == impl->limit_cap) {
        size_t ncap = impl->limit_cap ? (size_t)impl->limit_cap * 2u : 16u;
        size_t bytes = 0;
        if (ncap > UINT32_MAX || !tt::checked_mul(ncap, sizeof(const ASN1octet_t *), &bytes) ||
            !tt::can_alloc_hw(bytes))
            return false;
        auto *p = (const ASN1octet_t **)realloc(impl->limit_stack, bytes);
        if (!p) return false;
        impl->limit_stack = p;
        impl->limit_cap = (ASN1uint32_t)ncap;
    }
    impl->limit_stack[impl->limit_depth++] = eff;
    return true;
}

bool dec_remaining(ASN1decoding_t dec, size_t *out)
{
    if (!valid_dec(dec)) return false;
    if (!dec->buf || !dec->pos) { *out = 0; return true; }
    const ASN1octet_t *e = dec_end(dec);
    if (dec->pos < dec->buf || dec->pos > e) return false;
    *out = (size_t)(e - dec->pos);
    return true;
}

void *dec_alloc_impl(ASN1decoding_t dec, size_t size)
{
    if (dec && valid_dec(dec)) {
        auto *impl = (DecoderImpl *)dec;
        if (impl->decoded_buf) {
            size_t aligned_used = 0;
            if (!tt::checked_add<size_t>(impl->decoded_used, 7u, &aligned_used)) {
                dec->err = ASN1_ERR_MEMORY_;
                return nullptr;
            }
            aligned_used &= ~(size_t)7u;
            size_t need = size ? size : 1u;
            size_t next_used = 0;
            if (!tt::checked_add(aligned_used, need, &next_used) || next_used > UINT32_MAX) {
                dec->err = ASN1_ERR_MEMORY_;
                return nullptr;
            }
            impl->decoded_used = (ASN1uint32_t)next_used;
            if (next_used > impl->decoded_cap) {
                dec->err = ASN1_ERR_MEMORY_;
                return nullptr;
            }
            void *p = impl->decoded_buf + aligned_used;
            memset(p, 0, need);
            return p;
        }
    }
    void *p = tracked_alloc(size);
    if (!p) dec_set_err(dec, ASN1_ERR_MEMORY_);
    return p;
}

/* ---- Wire tag/length codecs ---- */
bool encode_tag_raw(ASN1encoding_t enc, ASN1uint32_t tag, bool force_constructed)
{
    uint8_t cls_cons = (uint8_t)((tag >> 24) & 0xE0u);
    if (force_constructed) cls_cons |= 0x20u;
    uint32_t num = tag & 0x1FFFFFFFu;
    if (num < 31u) {
        return enc_put_byte(enc, (uint8_t)(cls_cons | num));
    }
    if (!enc_put_byte(enc, (uint8_t)(cls_cons | 0x1Fu))) return false;
    uint8_t tmp[5];
    int k = 0;
    uint32_t v = num;
    while (v > 0) {
        tmp[k++] = (uint8_t)(v & 0x7Fu);
        v >>= 7;
    }
    for (int i = k - 1; i >= 0; i--) {
        uint8_t b = tmp[i] | (i > 0 ? 0x80u : 0x00u);
        if (!enc_put_byte(enc, b)) return false;
    }
    return true;
}

bool encode_length_raw(ASN1encoding_t enc, ASN1uint32_t len)
{
    if (len < 128u) return enc_put_byte(enc, (uint8_t)len);
    uint8_t buf[5];
    int n = 0;
    uint32_t v = len;
    while (v > 0) {
        buf[4 - n] = (uint8_t)(v & 0xFFu);
        v >>= 8;
        n++;
    }
    buf[4 - n] = (uint8_t)(0x80u | n);
    return enc_put_bytes(enc, buf + 4 - n, (size_t)(n + 1));
}

bool decode_tag_raw(ASN1decoding_t dec, ASN1uint32_t *out_tag, bool *out_constructed, bool advance)
{
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || rem == 0) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
    const ASN1octet_t *p = dec->pos;
    uint8_t b0 = p[0];
    uint32_t cls = ((uint32_t)(b0 & 0xC0u)) << 24;
    bool cons = (b0 & 0x20u) != 0;
    uint32_t num = b0 & 0x1Fu;
    size_t consumed = 1;
    if (num == 0x1Fu) {
        num = 0;
        bool done = false;
        for (size_t i = 0; i < 5; i++) {
            if (consumed >= rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            uint8_t bi = p[consumed++];
            if (i == 0 && bi == 0x80u) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
            if (num > (0x1FFFFFFFu >> 7)) { dec_set_err(dec, ASN1_ERR_LARGE_); return false; }
            num = (num << 7) | (bi & 0x7Fu);
            if (!(bi & 0x80u)) { done = true; break; }
        }
        /* Win11 msasn1 accepts non-minimal high-tag-number form (num < 31) so tag mismatch yields ASN1_ERR_BADTAG. */
        if (!done) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
    }
    if (advance) dec->pos += consumed;
    if (out_tag) *out_tag = cls | num;
    if (out_constructed) *out_constructed = cons;
    return true;
}

bool decode_length_raw(ASN1decoding_t dec, ASN1uint32_t *out_len, ASN1uint32_t *out_infinite)
{
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || rem == 0) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
    uint8_t b0 = *dec->pos++;
    rem--;
    if (b0 < 0x80u) {
        if (b0 > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
        if (out_len) *out_len = b0;
        if (out_infinite) *out_infinite = 0;
        return true;
    }
    if (b0 == 0x80u) {
        if (out_len) *out_len = 0;
        if (out_infinite) *out_infinite = 1;
        return true;
    }
    if (b0 == 0xFFu) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
    size_t n = b0 & 0x7Fu;
    if (n > 4u) { dec_set_err(dec, ASN1_ERR_LARGE_); return false; }
    if (n > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
    uint32_t len = 0;
    for (size_t i = 0; i < n; i++) len = (len << 8) | dec->pos[i];
    dec->pos += n;
    rem -= n;
    if (len > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
    if (out_len) *out_len = len;
    if (out_infinite) *out_infinite = 0;
    return true;
}

bool expect_tag(ASN1decoding_t dec, ASN1uint32_t expected_tag, bool *out_cons)
{
    const ASN1octet_t *saved = dec->pos;
    ASN1uint32_t got = 0;
    bool cons = false;
    if (!decode_tag_raw(dec, &got, &cons, true)) { dec->pos = (ASN1octet_t *)saved; return false; }
    ASN1uint32_t want = expected_tag & 0xDFFFFFFFu;
    if (got != want) {
        dec->pos = (ASN1octet_t *)saved;
        dec_set_err(dec, ASN1_ERR_BADTAG_);
        return false;
    }
    if (out_cons) *out_cons = cons;
    return true;
}

/* Iteratively skip one TLV (definite & arbitrarily nested indefinite length, O(1) memory) */
bool skip_tlv(ASN1decoding_t dec, size_t /*depth*/)
{
    size_t inf_depth = 0;
    for (;;) {
        if (inf_depth > 0) {
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || rem < 2) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            if (dec->pos[0] == 0 && dec->pos[1] == 0) {
                dec->pos += 2;
                inf_depth--;
                if (inf_depth == 0) return true;
                continue;
            }
        }
        ASN1uint32_t tag = 0;
        bool cons = false;
        if (!decode_tag_raw(dec, &tag, &cons, true)) return false;
        ASN1uint32_t len = 0, inf = 0;
        if (!decode_length_raw(dec, &len, &inf)) return false;
        if (!inf) {
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || len > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            dec->pos += len;
            if (inf_depth == 0) return true;
            continue;
        }
        if (!cons) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
        inf_depth++;
    }
}

/* Iteratively collect primitive or constructed octet/string content into `out` */
bool read_string_content(ASN1decoding_t dec, ASN1uint32_t expected_tag, ASN1uint32_t default_tag,
                         tt::TryBuf &out, size_t /*depth*/)
{
    auto *impl = (DecoderImpl *)dec;
    const ASN1uint32_t saved_limit_depth = impl->limit_depth;
    struct LimitRestore {
        DecoderImpl *impl;
        ASN1uint32_t depth;
        ~LimitRestore() { impl->limit_depth = depth; }
    } restore{ impl, saved_limit_depth };

    struct Frame { bool inf; const ASN1octet_t *end_ptr; };
    std::vector<Frame> frames;
    const ASN1uint32_t first_tag = expected_tag ? expected_tag : default_tag;

    for (;;) {
        while (!frames.empty()) {
            Frame &f = frames.back();
            size_t rem = 0;
            if (!dec_remaining(dec, &rem)) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            if (f.inf) {
                if (rem < 2) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
                if (dec->pos[0] == 0 && dec->pos[1] == 0) {
                    dec->pos += 2;
                    frames.pop_back();
                    if (frames.empty()) return true;
                    continue;
                }
            } else {
                if (dec->pos == f.end_ptr) {
                    if (impl->limit_depth > saved_limit_depth) impl->limit_depth--;
                    frames.pop_back();
                    if (frames.empty()) return true;
                    continue;
                }
                if (dec->pos > f.end_ptr) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
            }
            break;
        }
        ASN1uint32_t tag = frames.empty() ? first_tag : default_tag;
        bool cons = false;
        if (!expect_tag(dec, tag, &cons)) return false;
        ASN1uint32_t len = 0, inf = 0;
        if (!decode_length_raw(dec, &len, &inf)) return false;
        if (!cons) {
            if (inf) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || len > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            size_t next_sz = 0;
            if (!tt::checked_add(out.size(), (size_t)len, &next_sz) || next_sz > UINT32_MAX) {
                dec_set_err(dec, ASN1_ERR_LARGE_);
                return false;
            }
            if (len && !out.append(dec->pos, len)) {
                dec_set_err(dec, ASN1_ERR_MEMORY_);
                return false;
            }
            dec->pos += len;
            if (frames.empty()) return true;
            continue;
        }
        const ASN1octet_t *end_ptr = nullptr;
        if (!inf) {
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || len > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            end_ptr = dec->pos + len;
            if (!dec_limit_push(impl, end_ptr)) { dec_set_err(dec, ASN1_ERR_MEMORY_); return false; }
        }
        if (!tt::try_vec_grow(frames, frames.size() + 1u)) {
            dec_set_err(dec, ASN1_ERR_MEMORY_);
            return false;
        }
        frames.push_back(Frame{ inf != 0, end_ptr });
    }
}

/* Iteratively collect primitive or constructed BIT STRING content into `out` and `unused_bits` */
bool read_bitstring_content(ASN1decoding_t dec, ASN1uint32_t expected_tag,
                            tt::TryBuf &out, uint8_t &unused_bits, size_t /*depth*/)
{
    auto *impl = (DecoderImpl *)dec;
    const ASN1uint32_t saved_limit_depth = impl->limit_depth;
    struct LimitRestore {
        DecoderImpl *impl;
        ASN1uint32_t depth;
        ~LimitRestore() { impl->limit_depth = depth; }
    } restore{ impl, saved_limit_depth };

    struct Frame { bool inf; const ASN1octet_t *end_ptr; bool saw_unused; uint8_t ub; };
    std::vector<Frame> frames;
    const ASN1uint32_t first_tag = expected_tag ? expected_tag : 0x03u;
    unused_bits = 0;

    for (;;) {
        while (!frames.empty()) {
            Frame &f = frames.back();
            size_t rem = 0;
            if (!dec_remaining(dec, &rem)) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            bool done = false;
            if (f.inf) {
                if (rem < 2) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
                if (dec->pos[0] == 0 && dec->pos[1] == 0) { dec->pos += 2; done = true; }
            } else {
                if (dec->pos == f.end_ptr) {
                    if (impl->limit_depth > saved_limit_depth) impl->limit_depth--;
                    done = true;
                } else if (dec->pos > f.end_ptr) {
                    dec_set_err(dec, ASN1_ERR_CORRUPT_);
                    return false;
                }
            }
            if (done) {
                uint8_t child_ub = f.ub;
                frames.pop_back();
                if (frames.empty()) { unused_bits = child_ub; return true; }
                frames.back().ub = child_ub;
                if (child_ub != 0) frames.back().saw_unused = true;
                continue;
            }
            if (f.saw_unused) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
            break;
        }
        ASN1uint32_t tag = frames.empty() ? first_tag : 0x03u;
        bool cons = false;
        if (!expect_tag(dec, tag, &cons)) return false;
        ASN1uint32_t len = 0, inf = 0;
        if (!decode_length_raw(dec, &len, &inf)) return false;
        if (!cons) {
            if (inf || len == 0) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || len > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            uint8_t ub = dec->pos[0];
            if (ub > 7u || (len == 1u && ub != 0u)) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
            size_t bytes = len - 1u;
            size_t next_sz = 0;
            if (!tt::checked_add(out.size(), bytes, &next_sz) || next_sz > ((size_t)UINT32_MAX / 8u) + 1u) {
                dec_set_err(dec, ASN1_ERR_LARGE_);
                return false;
            }
            if (bytes && !out.append(dec->pos + 1, bytes)) {
                dec_set_err(dec, ASN1_ERR_MEMORY_);
                return false;
            }
            dec->pos += len;
            if (frames.empty()) { unused_bits = ub; return true; }
            frames.back().ub = ub;
            if (ub != 0) frames.back().saw_unused = true;
            continue;
        }
        const ASN1octet_t *end_ptr = nullptr;
        if (!inf) {
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || len > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
            end_ptr = dec->pos + len;
            if (!dec_limit_push(impl, end_ptr)) { dec_set_err(dec, ASN1_ERR_MEMORY_); return false; }
        }
        if (!tt::try_vec_grow(frames, frames.size() + 1u)) {
            dec_set_err(dec, ASN1_ERR_MEMORY_);
            return false;
        }
        frames.push_back(Frame{ inf != 0, end_ptr, false, 0 });
    }
}

/* ---- Integer helpers ---- */
bool decode_int_bytes(ASN1decoding_t dec, ASN1uint32_t tag, const ASN1octet_t **out_ptr, ASN1uint32_t *out_len)
{
    bool cons = false;
    if (!expect_tag(dec, tag ? tag : 0x02u, &cons)) return false;
    if (cons) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) return false;
    if (inf || len == 0) { dec_set_err(dec, ASN1_ERR_CORRUPT_); return false; }
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || len > rem) { dec_set_err(dec, ASN1_ERR_EOD_); return false; }
    *out_ptr = dec->pos;
    *out_len = len;
    dec->pos += len;
    return true;
}

bool decode_signed_range(const ASN1octet_t *p, ASN1uint32_t len, int64_t lo, int64_t hi, int64_t *out)
{
    if (!len) return false;
    /* Strip redundant leading sign-extension bytes while checking range */
    while (len > 1 && ((p[0] == 0x00u && !(p[1] & 0x80u)) || (p[0] == 0xFFu && (p[1] & 0x80u)))) {
        p++;
        len--;
    }
    if (len > 8) return false;
    uint64_t acc = (p[0] & 0x80u) ? ~0ull : 0ull;
    for (ASN1uint32_t i = 0; i < len; i++) acc = (acc << 8) | p[i];
    int64_t v = (int64_t)acc;
    if (v < lo || v > hi) return false;
    *out = v;
    return true;
}

bool decode_unsigned_range(const ASN1octet_t *p, ASN1uint32_t len, uint64_t hi, uint64_t *out)
{
    if (!len || (p[0] & 0x80u)) return false; /* negative */
    while (len > 1 && p[0] == 0x00u) { p++; len--; }
    if (len > 8) return false;
    uint64_t v = 0;
    for (ASN1uint32_t i = 0; i < len; i++) v = (v << 8) | p[i];
    if (v > hi) return false;
    *out = v;
    return true;
}

/* ---- Arbitrary-precision two's-complement ASN1intx_t helpers ---- */
bool intx_normalize(tt::TryBuf &v)
{
    if (v.size() == 0) { uint8_t z = 0; return v.append(&z, 1); }
    const uint8_t *p = (const uint8_t *)v.data();
    size_t i = 0;
    while (i + 1 < v.size() &&
           ((p[i] == 0x00u && !(p[i + 1] & 0x80u)) ||
            (p[i] == 0xFFu && (p[i + 1] & 0x80u)))) {
        i++;
    }
    if (i > 0) v.drop_front(i);
    return true;
}

bool intx_read(const ASN1intx_t *x, tt::TryBuf &out)
{
    out.drop_front(out.size());
    ASN1intx_t snap{};
    if (!x || !tt_peek_copy(&snap, x, sizeof snap)) return false;
    if (snap.length == 0) { uint8_t z = 0; return out.append(&z, 1); }
    if (!snap.value || !tt_mem_readable(snap.value, snap.length)) return false;
    if (!out.append(snap.value, snap.length)) return false;
    return intx_normalize(out);
}

bool intx_store_bytes(ASN1intx_t *dst, const uint8_t *src, size_t n)
{
    if (!dst || !tt_mem_writable(dst, sizeof *dst)) return false;
    tt::TryBuf norm;
    if (n && !norm.append(src, n)) return false;
    if (!intx_normalize(norm)) return false;
    if (norm.size() > UINT32_MAX) return false;
    ASN1octet_t *buf = (ASN1octet_t *)tracked_alloc(norm.size());
    if (!buf) return false;
    memcpy(buf, norm.data(), norm.size());
    dst->length = (ASN1uint32_t)norm.size();
    dst->value = buf;
    return true;
}

bool intx_store(ASN1intx_t *dst, const tt::TryBuf &v)
{
    return intx_store_bytes(dst, (const uint8_t *)v.data(), v.size());
}

int intx_cmp_vec(const tt::TryBuf &a, const tt::TryBuf &b)
{
    const uint8_t *pa = (const uint8_t *)a.data(), *pb = (const uint8_t *)b.data();
    bool neg_a = a.size() && (pa[0] & 0x80u);
    bool neg_b = b.size() && (pb[0] & 0x80u);
    if (neg_a != neg_b) return neg_a ? -1 : 1;
    size_t n = a.size() > b.size() ? a.size() : b.size();
    uint8_t ext_a = neg_a ? 0xFFu : 0x00u;
    uint8_t ext_b = neg_b ? 0xFFu : 0x00u;
    for (size_t i = 0; i < n; i++) {
        uint8_t ba = (i < n - a.size()) ? ext_a : pa[i - (n - a.size())];
        uint8_t bb = (i < n - b.size()) ? ext_b : pb[i - (n - b.size())];
        if (ba != bb) return (ba < bb) ? -1 : 1;
    }
    return 0;
}

bool intx_add_vec(const tt::TryBuf &a, const tt::TryBuf &b, bool sub, tt::TryBuf &res)
{
    res.drop_front(res.size());
    size_t max_ab = a.size() > b.size() ? a.size() : b.size();
    size_t n = 0;
    if (!tt::checked_add<size_t>(max_ab, 1u, &n) || !tt::can_alloc_hw(n)) return false;
    const uint8_t *pa = (const uint8_t *)a.data(), *pb = (const uint8_t *)b.data();
    uint8_t ext_a = (a.size() && (pa[0] & 0x80u)) ? 0xFFu : 0x00u;
    uint8_t ext_b = (b.size() && (pb[0] & 0x80u)) ? 0xFFu : 0x00u;
    std::unique_ptr<uint8_t, decltype(&free)> tmp((uint8_t *)malloc(n), free);
    if (!tmp) return false;
    uint32_t carry = sub ? 1u : 0u;
    for (size_t i = 0; i < n; i++) {
        size_t idx = n - 1u - i;
        uint8_t ba = (i < a.size()) ? pa[a.size() - 1u - i] : ext_a;
        uint8_t bb = (i < b.size()) ? pb[b.size() - 1u - i] : ext_b;
        if (sub) bb = (uint8_t)~bb;
        uint32_t sum = (uint32_t)ba + (uint32_t)bb + carry;
        tmp.get()[idx] = (uint8_t)(sum & 0xFFu);
        carry = sum >> 8;
    }
    if (!res.append(tmp.get(), n)) return false;
    return intx_normalize(res);
}

/* ---- OID wire codecs ---- */
bool encode_oid_arcs(const uint32_t *arcs, size_t count, std::vector<uint8_t> &out)
{
    out.clear();
    if (count < 2 || count > MAX_OID_ARCS) return false;
    if (arcs[0] > 2u) return false;
    if (arcs[0] < 2u && arcs[1] >= 40u) return false;
    uint64_t first = (uint64_t)arcs[0] * 40ull + (uint64_t)arcs[1];
    auto emit_subid = [&](uint64_t v) {
        uint8_t tmp[10];
        int k = 0;
        do {
            tmp[k++] = (uint8_t)(v & 0x7Fu);
            v >>= 7;
        } while (v > 0);
        for (int i = k - 1; i >= 0; i--)
            out.push_back((uint8_t)(tmp[i] | (i > 0 ? 0x80u : 0x00u)));
    };
    emit_subid(first);
    for (size_t i = 2; i < count; i++) emit_subid(arcs[i]);
    return true;
}

bool decode_oid_bytes(const uint8_t *p, size_t len, std::vector<uint32_t> &arcs)
{
    arcs.clear();
    if (len == 0) return false;
    size_t pos = 0;
    bool first = true;
    while (pos < len) {
        if (arcs.size() >= MAX_OID_ARCS) return false;
        if (p[pos] == 0x80u) return false; /* non-minimal base-128 */
        uint64_t v = 0;
        bool done = false;
        for (int k = 0; k < 10 && pos < len; k++) {
            uint8_t b = p[pos++];
            if (v > (UINT64_MAX >> 7)) return false;
            v = (v << 7) | (b & 0x7Fu);
            if (!(b & 0x80u)) { done = true; break; }
        }
        if (!done) return false;
        if (first) {
            first = false;
            if (v < 40ull) {
                arcs.push_back(0);
                arcs.push_back((uint32_t)v);
            } else if (v < 80ull) {
                arcs.push_back(1);
                arcs.push_back((uint32_t)(v - 40ull));
            } else {
                uint64_t s = v - 80ull;
                if (s > UINT32_MAX) return false;
                arcs.push_back(2);
                arcs.push_back((uint32_t)s);
            }
        } else {
            if (v > UINT32_MAX) return false;
            arcs.push_back((uint32_t)v);
        }
    }
    return arcs.size() >= 2;
}

/* ---- Time helpers ---- */
bool parse_digits(const uint8_t *p, size_t n, uint32_t *out)
{
    uint32_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') return false;
        v = v * 10u + (uint32_t)(p[i] - '0');
    }
    *out = v;
    return true;
}

int64_t days_from_civil(int y, unsigned m, unsigned d)
{
    return tt_days_from_civil(y, (int)m, (int)d);
}

int64_t time_to_utc_ms(int year, unsigned month, unsigned day, unsigned hour,
                       unsigned minute, unsigned second, unsigned ms, bool universal, int16_t diff_min)
{
    int64_t days = days_from_civil(year, month, day);
    int64_t secs = days * 86400 + (int64_t)hour * 3600 + (int64_t)minute * 60 + (int64_t)second;
    if (!universal) secs -= (int64_t)diff_min * 60;
    return secs * 1000 + (int64_t)ms;
}

void civil_from_days(int64_t z, int *y, unsigned *m, unsigned *d)
{
    int64_t yr = 0;
    int mo = 0, da = 0;
    tt_civil_from_days(z, &yr, &mo, &da);
    *y = (int)yr;
    *m = (unsigned)mo;
    *d = (unsigned)da;
}

void normalize_utc(int &year, uint8_t &month, uint8_t &day, uint8_t &hour,
                   uint8_t &minute, uint8_t &second, int16_t diff_min)
{
    if (diff_min == 0) return;
    int64_t days = days_from_civil(year, month, day);
    int64_t secs = days * 86400 + (int64_t)hour * 3600 + (int64_t)minute * 60 + (int64_t)second - (int64_t)diff_min * 60;
    int64_t ndays = secs >= 0 ? (secs / 86400) : ((secs - 86399) / 86400);
    int64_t rem = secs - ndays * 86400;
    int y = 0; unsigned m = 0, d = 0;
    civil_from_days(ndays, &y, &m, &d);
    year = y; month = (uint8_t)m; day = (uint8_t)d;
    hour = (uint8_t)(rem / 3600);
    minute = (uint8_t)((rem % 3600) / 60);
    second = (uint8_t)(rem % 60);
}

/* ---- CER chunked octet/string encoding ---- */
int encode_string_ber_or_cer(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t default_tag,
                             const uint8_t *data, size_t len, bool cer_chunk)
{
    if (!valid_enc(enc)) return 0;
    if (len && (!data || !tt_mem_readable(data, len))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (len > UINT32_MAX) return enc_fail(enc, ASN1_ERR_LARGE_);
    ASN1uint32_t t = tag ? tag : default_tag;
    if (cer_chunk && enc->eRule == ASN1_BER_RULE_CER_ && len > 1000u) {
        if (!encode_tag_raw(enc, t, true)) return 0;
        if (!enc_put_byte(enc, 0x80u)) return 0;
        size_t off = 0;
        while (off < len) {
            size_t chunk = (len - off > 1000u) ? 1000u : (len - off);
            if (!encode_tag_raw(enc, default_tag, false)) return 0;
            if (!encode_length_raw(enc, (ASN1uint32_t)chunk)) return 0;
            if (!enc_put_bytes(enc, data + off, chunk)) return 0;
            off += chunk;
        }
        static const uint8_t eoc[2] = { 0, 0 };
        return enc_put_bytes(enc, eoc, 2) ? 1 : 0;
    }
    if (!encode_tag_raw(enc, t, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)len)) return 0;
    return enc_put_bytes(enc, data, len) ? 1 : 0;
}

} // namespace

/* ============================================================================
 * Module, Encoder, Decoder, World lifecycle & Options
 * ============================================================================ */

static WINAPI ASN1module_t tt_ASN1_CreateModule(
    ASN1uint32_t nVersion, ASN1encodingrule_e eRule, ASN1uint32_t dwFlags, ASN1uint32_t cPDU,
    const ASN1GenericFun_t apfnEncoder[], const ASN1GenericFun_t apfnDecoder[],
    const ASN1FreeFun_t apfnFreeMemory[], const ASN1uint32_t acbStructSize[], ASN1magic_t nModuleName)
{
    (void)nVersion;
    if (!apfnEncoder || !apfnDecoder || !apfnFreeMemory || !acbStructSize) return nullptr;
    if (cPDU) {
        size_t fn_bytes = 0, sz_bytes = 0;
        if (!tt::checked_mul<size_t>(cPDU, sizeof(void *), &fn_bytes) ||
            !tt::checked_mul<size_t>(cPDU, sizeof(ASN1uint32_t), &sz_bytes))
            return nullptr;
        if (!tt_mem_readable(apfnEncoder, fn_bytes) ||
            !tt_mem_readable(apfnDecoder, fn_bytes) ||
            !tt_mem_readable(apfnFreeMemory, fn_bytes) ||
            !tt_mem_readable(acbStructSize, sz_bytes))
            return nullptr;
    }

    bool is_per = (eRule & ASN1_PER_RULE_) != 0 && (eRule & ~ASN1_PER_RULE_) == 0;
    bool is_ber = (eRule & ASN1_BER_RULE_) != 0 && (eRule & ~ASN1_BER_RULE_) == 0;
    if (eRule != 0 && !is_per && !is_ber) return nullptr;

    size_t fn_bytes = 0, sz_bytes = 0, extra = 0, total = sizeof(ModuleImpl);
    if (cPDU) {
        if (!tt::checked_mul<size_t>(cPDU, sizeof(void *), &fn_bytes) ||
            !tt::checked_mul<size_t>(cPDU, sizeof(ASN1uint32_t), &sz_bytes) ||
            !tt::checked_mul<size_t>(is_ber ? 3u : 1u, fn_bytes, &extra) ||
            !tt::checked_add<size_t>(extra, sz_bytes, &extra) ||
            !tt::checked_add<size_t>(total, extra, &total))
            return nullptr;
    }

    if (!tt::can_alloc_hw(total)) return nullptr;
    auto *impl = (ModuleImpl *)calloc(1, total);
    if (!impl) return nullptr;
    ASN1module_s *mod = &impl->pub;
    mod->nModuleName = nModuleName;
    mod->eRule = eRule;
    mod->dwFlags = dwFlags;
    mod->cPDUs = cPDU;
    mod->apfnFreeMemory = apfnFreeMemory;
    mod->acbStructSize = acbStructSize;
    /* a PER module keeps no functions since Windows 7 (its PDUs fail with ASN1_ERR_BADPDU); Wine's msasn1 asn1.c 80/82
     * expect XP's tables */
    if (is_ber) {
        mod->BER.apfnEncoder = (const ASN1BerEncFun_t *)apfnEncoder;
        mod->BER.apfnDecoder = (const ASN1BerDecFun_t *)apfnDecoder;
    }
    impl->cpdus = cPDU;
    if (cPDU) {
        uint8_t *tail = (uint8_t *)(impl + 1);
        if (is_ber) {
            impl->ber_enc = (ASN1BerEncFun_t *)tail;
            tail += fn_bytes;
            impl->ber_dec = (ASN1BerDecFun_t *)tail;
            tail += fn_bytes;
            if (!tt_peek_copy(impl->ber_enc, apfnEncoder, fn_bytes) ||
                !tt_peek_copy(impl->ber_dec, apfnDecoder, fn_bytes)) {
                free(impl);
                return nullptr;
            }
        }
        impl->free_fns = (ASN1FreeFun_t *)tail;
        tail += fn_bytes;
        impl->struct_sizes = (ASN1uint32_t *)tail;
        if (!tt_peek_copy(impl->free_fns, apfnFreeMemory, fn_bytes) ||
            !tt_peek_copy(impl->struct_sizes, acbStructSize, sz_bytes)) {
            free(impl);
            return nullptr;
        }
    }
    bool ok = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (tt::try_hash_insert_probe(g_modules)) {
            g_modules.insert(mod);
            ok = true;
        }
    }
    if (!ok) { free(impl); return nullptr; }
    return mod;
}

static WINAPI void tt_ASN1_CloseModule(ASN1module_t pModule)
{
    if (!pModule) return;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        auto it = g_modules.find(pModule);
        if (it != g_modules.end()) {
            g_modules.erase(it);
            owned = true;
        }
    }
    if (owned) free(pModule);
}

static WINAPI void tt_ASN1_CloseEncoder(ASN1encoding_t pEncoderInfo);
static WINAPI ASN1error_e tt_ASN1_CreateEncoder(
    ASN1module_t pModule, ASN1encoding_t *ppEncoderInfo,
    ASN1octet_t *pbBuf, ASN1uint32_t cbBufSize, ASN1encoding_t pParent)
{
    if (!pModule || !ppEncoderInfo || !tt_mem_writable(ppEncoderInfo, sizeof *ppEncoderInfo))
        return ASN1_ERR_BADARGS_;
    if (!valid_mod(pModule)) return ASN1_ERR_BADARGS_;
    if (pParent && !valid_enc(pParent)) return ASN1_ERR_BADARGS_;
    if (pbBuf && cbBufSize && !tt_mem_writable(pbBuf, cbBufSize))
        return ASN1_ERR_BADARGS_;

    auto *impl = (EncoderImpl *)calloc(1, sizeof(EncoderImpl));
    if (!impl) return ASN1_ERR_MEMORY_;

    impl->pub.magic = ASN1_ENC_MAGIC;
    impl->pub.version = 0;
    impl->pub.module = pModule;
    impl->pub.err = ASN1_SUCCESS_;
    impl->pub.eRule = pModule->eRule;
    impl->pub.dwFlags = pModule->dwFlags;
    impl->parent = pParent;

    if (pbBuf && cbBufSize) {
        impl->pub.buf = pbBuf;
        impl->pub.pos = pbBuf;
        impl->pub.size = cbBufSize;
        impl->pub.dwFlags |= ASN1ENCODE_SETBUFFER_;
        impl->fixed_buf = true;
    }

    bool ok = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (tt::try_hash_insert_probe(g_encoders)) {
            g_encoders.insert(impl);
            ok = true;
        }
    }
    if (!ok) { free(impl); return ASN1_ERR_MEMORY_; }
    ASN1encoding_t enc_out = &impl->pub;
    if (!tt_poke_copy(ppEncoderInfo, &enc_out, sizeof enc_out)) {
        tt_ASN1_CloseEncoder(enc_out);
        return ASN1_ERR_BADARGS_;
    }
    return ASN1_SUCCESS_;
}

static WINAPI void tt_ASN1_CloseEncoder(ASN1encoding_t pEncoderInfo)
{
    reap_retired_asn1();
    if (!pEncoderInfo) return;
    auto *impl = (EncoderImpl *)pEncoderInfo;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        auto it = g_encoders.find(impl);
        if (it != g_encoders.end()) {
            g_encoders.erase(it);
            if (impl->pins > 0) {
                impl->closing = true;
                return;
            }
            owned = true;
        }
    }
    if (owned) {
        impl->pub.magic = 0;
        free(impl);
    }
}

static WINAPI void tt_ASN1_CloseEncoder2(ASN1encoding_t pEncoderInfo)
{
    reap_retired_asn1();
    if (!pEncoderInfo) return;
    auto *impl = (EncoderImpl *)pEncoderInfo;
    ASN1octet_t *buf_to_free = nullptr;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        auto it = g_encoders.find(impl);
        if (it != g_encoders.end()) {
            g_encoders.erase(it);
            if (impl->pins > 0) {
                impl->closing = true;
                impl->close_free_buf = true;
                return;
            }
            owned = true;
            if (impl->owns_buf && impl->pub.buf) buf_to_free = impl->pub.buf;
        }
    }
    if (buf_to_free) tracked_free(buf_to_free);
    if (owned) {
        impl->pub.magic = 0;
        free(impl);
    }
}

static WINAPI void tt_ASN1_FreeEncoded(ASN1encoding_t pEncoderInfo, void *pBuf)
{
    if (!pBuf) return;
    if (pEncoderInfo && valid_enc(pEncoderInfo)) {
        auto *impl = (EncoderImpl *)pEncoderInfo;
        if (impl->pub.buf == pBuf) {
            impl->pub.buf = nullptr;
            impl->pub.pos = nullptr;
            impl->pub.size = 0;
            impl->pub.len = 0;
            impl->owns_buf = false;
            impl->fixed_buf = false;
        }
    }
    tracked_free(pBuf);
}

static WINAPI ASN1error_e tt_ASN1_Encode(
    ASN1encoding_t pEncoderInfo, void *pDataStruct, ASN1uint32_t nPduNum,
    ASN1uint32_t dwFlags, ASN1octet_t *pbBuf, ASN1uint32_t cbBufSize)
{
    if (!valid_enc(pEncoderInfo)) return ASN1_ERR_BADARGS_;
    auto *impl = (EncoderImpl *)pEncoderInfo;
    ASN1module_t mod = pEncoderInfo->module;
    if (!mod) return enc_set_err(pEncoderInfo, ASN1_ERR_BADARGS_);
    ASN1BerEncFun_t ber_fn = nullptr;
    ASN1PerEncFun_t per_fn = nullptr;
    ASN1error_e lookup_err = ASN1_SUCCESS_;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (g_modules.find(mod) == g_modules.end()) {
            lookup_err = ASN1_ERR_BADARGS_;
        } else {
            auto *m = (ModuleImpl *)mod;
            if (nPduNum >= m->cpdus) {
                lookup_err = ASN1_ERR_BADPDU_;
            } else if (pEncoderInfo->eRule & ASN1_BER_RULE_) {
                if (!m->ber_enc || !m->ber_enc[nPduNum]) lookup_err = ASN1_ERR_BADPDU_;
                else ber_fn = m->ber_enc[nPduNum];
            } else if (pEncoderInfo->eRule & ASN1_PER_RULE_) {
                lookup_err = ASN1_ERR_BADPDU_;
            } else {
                lookup_err = ASN1_ERR_RULE_;
            }
        }
    }
    if (lookup_err != ASN1_SUCCESS_) return enc_set_err(pEncoderInfo, lookup_err);
    if (!pDataStruct || !tt_mem_readable(pDataStruct, 1)) return enc_set_err(pEncoderInfo, ASN1_ERR_BADARGS_);
    if (!tt_code_callable(ber_fn ? (const void *)ber_fn : (const void *)per_fn))
        return enc_set_err(pEncoderInfo, ASN1_ERR_BADPDU_);

    pEncoderInfo->err = ASN1_SUCCESS_;
    bool allocated_here = false;

    if (dwFlags & ASN1ENCODE_SETBUFFER_) {
        if (!pbBuf || !cbBufSize || !tt_mem_writable(pbBuf, cbBufSize))
            return enc_set_err(pEncoderInfo, ASN1_ERR_BADARGS_);
        pEncoderInfo->buf = pbBuf;
        pEncoderInfo->pos = pbBuf;
        pEncoderInfo->size = cbBufSize;
        pEncoderInfo->len = 0;
        impl->owns_buf = false;
        impl->fixed_buf = true;
    } else if (dwFlags & ASN1ENCODE_ALLOCATEBUFFER_) {
        pEncoderInfo->buf = nullptr;
        pEncoderInfo->pos = nullptr;
        pEncoderInfo->size = 0;
        pEncoderInfo->len = 0;
        impl->owns_buf = false;
        impl->fixed_buf = false;
        allocated_here = true;
    } else if (dwFlags & ASN1ENCODE_REUSEBUFFER_) {
        if (pEncoderInfo->buf) {
            pEncoderInfo->pos = pEncoderInfo->buf;
            pEncoderInfo->len = 0;
        } else {
            impl->owns_buf = false;
            impl->fixed_buf = false;
            allocated_here = true;
        }
    } else if (dwFlags & ASN1ENCODE_APPEND_) {
        if (!pEncoderInfo->buf) {
            impl->owns_buf = false;
            impl->fixed_buf = false;
            allocated_here = true;
        }
    } else {
        /* Default: if caller gave pbBuf/cbBufSize use it; else reuse or allocate */
        if (pbBuf && cbBufSize) {
            if (!tt_mem_writable(pbBuf, cbBufSize)) return enc_set_err(pEncoderInfo, ASN1_ERR_BADARGS_);
            pEncoderInfo->buf = pbBuf;
            pEncoderInfo->pos = pbBuf;
            pEncoderInfo->size = cbBufSize;
            pEncoderInfo->len = 0;
            impl->owns_buf = false;
            impl->fixed_buf = true;
        } else if (pEncoderInfo->buf) {
            pEncoderInfo->pos = pEncoderInfo->buf;
            pEncoderInfo->len = 0;
        } else {
            impl->owns_buf = false;
            impl->fixed_buf = false;
            allocated_here = true;
        }
    }

    /* Pin encoder across guest PDU callback and clean up newly allocated buffer on SEH unwind */
    reap_retired_asn1();
    auto *eg = new (std::nothrow) EncPinGuard{ impl, allocated_here, nullptr, nullptr };
    if (!eg) return enc_set_err(pEncoderInfo, ASN1_ERR_MEMORY_);
    tt::UnwindUndo eg_undo(nullptr, [](void *p) {
        if (!p) return;
        auto *g = (EncPinGuard *)p;
        EncoderImpl *e = g->impl;
        tt_mutex_lock_plain(&g_asn1_lock);
        if (g->allocated_here && e->owns_buf && e->pub.buf) {
            g->buf_to_free = e->pub.buf;
            e->pub.buf = nullptr;
            e->pub.pos = nullptr;
            e->pub.size = 0;
            e->pub.len = 0;
            e->owns_buf = false;
        }
        if (e->pins > 0) e->pins--;
        if (e->pins == 0 && e->closing) {
            e->next_retired = g_retired_encoders;
            __atomic_store_n(&g_retired_encoders, e, __ATOMIC_RELEASE);
        }
        g->next_retired = g_retired_enc_guards;
        __atomic_store_n(&g_retired_enc_guards, g, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_msasn1_drain_hook);
        tt_mutex_unlock_plain(&g_asn1_lock);
    }, true);
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (g_encoders.find(impl) == g_encoders.end()) {
            delete eg;
            return ASN1_ERR_BADARGS_;
        }
        impl->pins++;
        eg_undo.held(eg);
    }

    /* Invoke guest encoder callback OUTSIDE any locks */
    ASN1int32_t ok;
    {
        tt::AppCall ac;
        ok = ber_fn ? ber_fn(pEncoderInfo, 0, pDataStruct) : per_fn(pEncoderInfo, pDataStruct);
    }
    ASN1error_e ret_err = ASN1_SUCCESS_;
    if (ok && pEncoderInfo->err >= 0) {
        if (pEncoderInfo->buf && pEncoderInfo->pos && pEncoderInfo->pos >= pEncoderInfo->buf)
            pEncoderInfo->len = (ASN1uint32_t)(pEncoderInfo->pos - pEncoderInfo->buf);
        ret_err = pEncoderInfo->err;
    } else {
        if (allocated_here && impl->owns_buf && pEncoderInfo->buf) {
            tracked_free(pEncoderInfo->buf);
            pEncoderInfo->buf = nullptr;
            pEncoderInfo->pos = nullptr;
            pEncoderInfo->size = 0;
            pEncoderInfo->len = 0;
            impl->owns_buf = false;
        }
        if (pEncoderInfo->err >= 0) pEncoderInfo->err = ASN1_ERR_INTERNAL_;
        ret_err = pEncoderInfo->err;
    }
    ASN1octet_t *close_buf = nullptr;
    bool do_free = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (impl->pins > 0) impl->pins--;
        if (impl->pins == 0 && impl->closing) {
            do_free = true;
            if (impl->close_free_buf && impl->owns_buf && impl->pub.buf) {
                auto it = g_allocs.find(impl->pub.buf);
                if (it != g_allocs.end()) {
                    g_allocs.erase(it);
                    close_buf = impl->pub.buf;
                }
                impl->pub.buf = nullptr;
                impl->owns_buf = false;
            }
        }
        eg_undo.end();
    }
    delete eg;
    if (close_buf) free(close_buf);
    if (do_free) {
        impl->pub.magic = 0;
        free(impl);
    }
    return ret_err;
}

static WINAPI void tt_ASN1_CloseDecoder(ASN1decoding_t pDecoderInfo);
static WINAPI ASN1error_e tt_ASN1_CreateDecoderEx(
    ASN1module_t pModule, ASN1decoding_t *ppDecoderInfo,
    ASN1octet_t *pbBuf, ASN1uint32_t cbBufSize, ASN1decoding_t pParent, ASN1uint32_t dwFlags)
{
    if (!pModule || !ppDecoderInfo || !tt_mem_writable(ppDecoderInfo, sizeof *ppDecoderInfo))
        return ASN1_ERR_BADARGS_;
    if (!valid_mod(pModule)) return ASN1_ERR_BADARGS_;
    if (pParent && !valid_dec(pParent)) return ASN1_ERR_BADARGS_;
    if (pbBuf && cbBufSize && !tt_mem_readable(pbBuf, cbBufSize))
        return ASN1_ERR_BADARGS_;

    auto *impl = (DecoderImpl *)calloc(1, sizeof(DecoderImpl));
    if (!impl) return ASN1_ERR_MEMORY_;

    impl->pub.magic = ASN1_DEC_MAGIC;
    impl->pub.version = 0;
    impl->pub.module = pModule;
    impl->pub.size = cbBufSize;
    impl->pub.err = ASN1_SUCCESS_;
    impl->pub.eRule = pModule->eRule;
    impl->pub.dwFlags = pModule->dwFlags | dwFlags;
    impl->parent = pParent;

    if (pbBuf) {
        impl->pub.buf = pbBuf;
        impl->pub.pos = pbBuf;
        impl->pub.dwFlags |= ASN1DECODE_SETBUFFER_;
    }

    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (!tt::try_hash_insert_probe(g_decoders)) {
            l.unlock();
            free(impl);
            return ASN1_ERR_MEMORY_;
        }
        g_decoders.insert(impl);
    }
    ASN1decoding_t dec_out = &impl->pub;
    if (!tt_poke_copy(ppDecoderInfo, &dec_out, sizeof dec_out)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_asn1_lock);
            auto it = g_decoders.find(impl);
            if (it != g_decoders.end()) {
                impl->pub.dwFlags &= ~ASN1DECODE_AUTOFREEBUFFER_;
                g_decoders.erase(it);
                if (impl->pins > 0) impl->closing = true;
                else owned = true;
            }
        }
        if (owned) {
            free(impl->limit_stack);
            impl->pub.magic = 0;
            free(impl);
        }
        return ASN1_ERR_BADARGS_;
    }
    return ASN1_SUCCESS_;
}

static WINAPI ASN1error_e tt_ASN1_CreateDecoder(
    ASN1module_t pModule, ASN1decoding_t *ppDecoderInfo,
    ASN1octet_t *pbBuf, ASN1uint32_t cbBufSize, ASN1decoding_t pParent)
{
    return tt_ASN1_CreateDecoderEx(pModule, ppDecoderInfo, pbBuf, cbBufSize, pParent, 0);
}

static WINAPI void tt_ASN1_CloseDecoder(ASN1decoding_t pDecoderInfo)
{
    reap_retired_asn1();
    if (!pDecoderInfo) return;
    auto *impl = (DecoderImpl *)pDecoderInfo;
    ASN1octet_t *buf_to_free = nullptr;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        auto it = g_decoders.find(impl);
        if (it != g_decoders.end()) {
            g_decoders.erase(it);
            if (impl->pins > 0) {
                impl->closing = true;
                return;
            }
            owned = true;
            if ((impl->pub.dwFlags & ASN1DECODE_AUTOFREEBUFFER_) && impl->pub.buf)
                buf_to_free = impl->pub.buf;
        }
    }
    if (buf_to_free) tracked_free(buf_to_free);
    if (owned) {
        free(impl->limit_stack);
        impl->pub.magic = 0;
        free(impl);
    }
}

static WINAPI void tt_ASN1_FreeDecoded(ASN1decoding_t pDecoderInfo, void *pDataStruct, ASN1uint32_t nPduNum)
{
    if (!pDataStruct) return;
    ASN1FreeFun_t free_fn = nullptr;
    if (pDecoderInfo && valid_dec(pDecoderInfo) && nPduNum != ASN1DECFREE_NON_PDU_ID_) {
        ASN1module_t mod = pDecoderInfo->module;
        if (mod) {
            tt::SysvScopedLock l(g_asn1_lock);
            if (g_modules.find(mod) != g_modules.end()) {
                auto *m = (ModuleImpl *)mod;
                if (nPduNum < m->cpdus && m->free_fns)
                    free_fn = m->free_fns[nPduNum];
            }
        }
    }
    if (free_fn && tt_code_callable((const void *)free_fn)) {
        tt::UnwindUndo undo_data(pDataStruct, tracked_free);
        tt::AppCall ac;
        free_fn(pDataStruct);
    }
    tracked_free(pDataStruct);
}

static WINAPI ASN1error_e tt_ASN1_Decode(
    ASN1decoding_t pDecoderInfo, void **ppDataStruct, ASN1uint32_t nPduNum,
    ASN1uint32_t dwFlags, ASN1octet_t *pbBuf, ASN1uint32_t cbBufSize)
{
    /* Pin decoder at entry so concurrent ASN1_CloseDecoder defers free and never races or deadlocks tracked_free */
    reap_retired_asn1();
    if (!pDecoderInfo) return ASN1_ERR_BADARGS_;
    auto *impl = (DecoderImpl *)pDecoderInfo;
    tt::UnwindUndo dg_undo(nullptr, [](void *p) {
        if (!p) return;
        auto *d = (DecoderImpl *)p;
        tt_mutex_lock_plain(&g_asn1_lock);
        if (d->pins > 0) d->pins--;
        if (d->pins == 0 && d->closing) {
            d->next_retired = g_retired_decoders;
            __atomic_store_n(&g_retired_decoders, d, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_msasn1_drain_hook);
        }
        tt_mutex_unlock_plain(&g_asn1_lock);
    }, true);
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (g_decoders.find(impl) == g_decoders.end() || pDecoderInfo->magic != ASN1_DEC_MAGIC)
            return ASN1_ERR_BADARGS_;
        impl->pins++;
        dg_undo.held(impl);
    }

    ASN1error_e ret_err = ASN1_SUCCESS_;
    ASN1module_t mod = nullptr;
    ASN1BerDecFun_t ber_fn = nullptr;
    ASN1PerDecFun_t per_fn = nullptr;
    ASN1uint32_t struct_sz = 0;
    ASN1error_e lookup_err = ASN1_SUCCESS_;
    void *out_struct = nullptr;
    const ASN1octet_t *start_pos = nullptr;
    ASN1int32_t ok = 0;

    if (!ppDataStruct || !tt_mem_writable(ppDataStruct, sizeof *ppDataStruct)) {
        ret_err = dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
        goto done;
    }
    *ppDataStruct = nullptr;

    mod = pDecoderInfo->module;
    if (!mod) {
        ret_err = dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
        goto done;
    }
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (g_modules.find(mod) == g_modules.end()) {
            lookup_err = ASN1_ERR_BADARGS_;
        } else {
            auto *m = (ModuleImpl *)mod;
            if (nPduNum >= m->cpdus) {
                lookup_err = ASN1_ERR_BADPDU_;
            } else if (pDecoderInfo->eRule & ASN1_BER_RULE_) {
                if (!m->ber_dec || !m->ber_dec[nPduNum]) lookup_err = ASN1_ERR_BADPDU_;
                else ber_fn = m->ber_dec[nPduNum];
            } else if (pDecoderInfo->eRule & ASN1_PER_RULE_) {
                lookup_err = ASN1_ERR_BADPDU_;
            } else {
                lookup_err = ASN1_ERR_RULE_;
            }
            if (lookup_err == ASN1_SUCCESS_ && m->struct_sizes)
                struct_sz = m->struct_sizes[nPduNum];
        }
    }
    if (lookup_err != ASN1_SUCCESS_) {
        ret_err = dec_set_err(pDecoderInfo, lookup_err);
        goto done;
    }
    if (!tt_code_callable(ber_fn ? (const void *)ber_fn : (const void *)per_fn)) {
        ret_err = dec_set_err(pDecoderInfo, ASN1_ERR_BADPDU_);
        goto done;
    }

    pDecoderInfo->err = ASN1_SUCCESS_;
    impl->limit_depth = 0;

    if ((dwFlags & ASN1DECODE_SETBUFFER_) || (pbBuf && !(dwFlags & (ASN1DECODE_REWINDBUFFER_ | ASN1DECODE_APPENDED_)))) {
        if (!pbBuf || !cbBufSize || !tt_mem_readable(pbBuf, cbBufSize)) {
            ret_err = dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
            goto done;
        }
        pDecoderInfo->buf = pbBuf;
        pDecoderInfo->pos = pbBuf;
        pDecoderInfo->size = cbBufSize;
        pDecoderInfo->len = 0;
    } else if (dwFlags & ASN1DECODE_REWINDBUFFER_) {
        if (!pDecoderInfo->buf || !pDecoderInfo->size) {
            ret_err = dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
            goto done;
        }
        pDecoderInfo->pos = pDecoderInfo->buf;
        pDecoderInfo->len = 0;
    } else if (dwFlags & ASN1DECODE_APPENDED_) {
        if (!pDecoderInfo->buf || !pDecoderInfo->pos) {
            ret_err = dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
            goto done;
        }
    } else if (!pDecoderInfo->buf || !pDecoderInfo->size) {
        ret_err = dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
        goto done;
    }

    if (impl->decoded_buf) impl->decoded_used = 0;

    out_struct = dec_alloc_impl(pDecoderInfo, struct_sz ? struct_sz : 1u);
    if (!out_struct) {
        ret_err = pDecoderInfo->err < 0 ? pDecoderInfo->err : ASN1_ERR_MEMORY_;
        goto done;
    }

    {
        bool closed = false;
        {
            tt::SysvScopedLock l(g_asn1_lock);
            closed = impl->closing;
        }
        if (closed) {
            tracked_free(out_struct);
            ret_err = ASN1_ERR_BADARGS_;
            goto done;
        }
    }

    start_pos = pDecoderInfo->pos;
    /* Invoke guest decoder callback OUTSIDE any locks */
    {
        tt::UnwindUndo undo_out(out_struct, tracked_free);
        tt::AppCall ac;
        ok = ber_fn ? ber_fn(pDecoderInfo, 0, out_struct) : per_fn(pDecoderInfo, out_struct);
    }
    if (ok && pDecoderInfo->err >= 0) {
        pDecoderInfo->len = (ASN1uint32_t)(pDecoderInfo->pos - start_pos);
        *ppDataStruct = out_struct;
        /* Win11 msasn1 returns ASN1_WRN_NOEOD (1002) when trailing bytes remain after the decoded PDU. */
        if (pDecoderInfo->err == ASN1_SUCCESS_ && pDecoderInfo->pos < pDecoderInfo->buf + pDecoderInfo->size)
            pDecoderInfo->err = ASN1_WRN_NOEOD_;
        ret_err = pDecoderInfo->err;
    } else {
        tt_ASN1_FreeDecoded(pDecoderInfo, out_struct, nPduNum);
        *ppDataStruct = nullptr;
        if (pDecoderInfo->err >= 0) pDecoderInfo->err = ASN1_ERR_CORRUPT_;
        ret_err = pDecoderInfo->err;
    }
done:
    ASN1octet_t *close_buf = nullptr;
    bool do_free = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (impl->pins > 0) impl->pins--;
        if (impl->pins == 0 && impl->closing) {
            do_free = true;
            if ((impl->pub.dwFlags & ASN1DECODE_AUTOFREEBUFFER_) && impl->pub.buf) {
                auto it = g_allocs.find(impl->pub.buf);
                if (it != g_allocs.end()) {
                    g_allocs.erase(it);
                    close_buf = impl->pub.buf;
                }
                impl->pub.buf = nullptr;
            }
        }
        dg_undo.end();
    }
    if (close_buf) free(close_buf);
    if (do_free) {
        free(impl->limit_stack);
        impl->pub.magic = 0;
        free(impl);
    }
    return ret_err;
}

static WINAPI ASN1error_e tt_ASN1_SetEncoderOption(ASN1encoding_t pEncoderInfo, ASN1optionparam_t *pOptParam)
{
    if (!valid_enc(pEncoderInfo) || !pOptParam || !tt_mem_readable(pOptParam, sizeof *pOptParam))
        return ASN1_ERR_BADARGS_;
    auto *impl = (EncoderImpl *)pEncoderInfo;
    switch (pOptParam->eOption) {
    case ASN1OPT_CHANGE_RULE_: {
        ASN1encodingrule_e nr = pOptParam->eRule;
        ASN1encodingrule_e mr = valid_mod(pEncoderInfo->module) ? pEncoderInfo->module->eRule : 0;
        bool ok_rule = ((mr & ASN1_BER_RULE_) && (nr & ASN1_BER_RULE_) && !(nr & ~ASN1_BER_RULE_)) ||
                       ((mr & ASN1_PER_RULE_) && (nr & ASN1_PER_RULE_) && !(nr & ~ASN1_PER_RULE_));
        if (!ok_rule) return enc_set_err(pEncoderInfo, ASN1_ERR_RULE_);
        pEncoderInfo->eRule = nr;
        return ASN1_SUCCESS_;
    }
    case ASN1OPT_NOT_REUSE_BUFFER_:
        if (impl->owns_buf && pEncoderInfo->buf) tracked_free(pEncoderInfo->buf);
        pEncoderInfo->buf = nullptr;
        pEncoderInfo->pos = nullptr;
        pEncoderInfo->size = 0;
        pEncoderInfo->len = 0;
        impl->owns_buf = false;
        impl->fixed_buf = false;
        return ASN1_SUCCESS_;
    case ASN1OPT_REWIND_BUFFER_:
        pEncoderInfo->pos = pEncoderInfo->buf;
        pEncoderInfo->len = 0;
        pEncoderInfo->bit = 0;
        return ASN1_SUCCESS_;
    default:
        return enc_set_err(pEncoderInfo, ASN1_ERR_BADARGS_);
    }
}

static WINAPI ASN1error_e tt_ASN1_GetEncoderOption(ASN1encoding_t pEncoderInfo, ASN1optionparam_t *pOptParam)
{
    if (!valid_enc(pEncoderInfo) || !pOptParam || !tt_mem_writable(pOptParam, sizeof *pOptParam))
        return ASN1_ERR_BADARGS_;
    switch (pOptParam->eOption) {
    case ASN1OPT_GET_RULE_:
        pOptParam->eRule = pEncoderInfo->eRule;
        return ASN1_SUCCESS_;
    default:
        return enc_set_err(pEncoderInfo, ASN1_ERR_BADARGS_);
    }
}

static WINAPI ASN1error_e tt_ASN1_SetDecoderOption(ASN1decoding_t pDecoderInfo, ASN1optionparam_t *pOptParam)
{
    ASN1optionparam_t opt{};
    if (!valid_dec(pDecoderInfo) || !pOptParam || !tt_peek_copy(&opt, pOptParam, sizeof opt))
        return ASN1_ERR_BADARGS_;
    auto *impl = (DecoderImpl *)pDecoderInfo;
    switch (opt.eOption) {
    case ASN1OPT_CHANGE_RULE_: {
        ASN1encodingrule_e nr = opt.eRule;
        ASN1encodingrule_e mr = valid_mod(pDecoderInfo->module) ? pDecoderInfo->module->eRule : 0;
        bool ok_rule = ((mr & ASN1_BER_RULE_) && (nr & ASN1_BER_RULE_) && !(nr & ~ASN1_BER_RULE_)) ||
                       ((mr & ASN1_PER_RULE_) && (nr & ASN1_PER_RULE_) && !(nr & ~ASN1_PER_RULE_));
        if (!ok_rule) return dec_set_err(pDecoderInfo, ASN1_ERR_RULE_);
        pDecoderInfo->eRule = nr;
        return ASN1_SUCCESS_;
    }
    case ASN1OPT_REWIND_BUFFER_:
        pDecoderInfo->pos = pDecoderInfo->buf;
        pDecoderInfo->len = 0;
        pDecoderInfo->bit = 0;
        impl->limit_depth = 0;
        return ASN1_SUCCESS_;
    case ASN1OPT_SET_DECODED_BUFFER_:
        if (opt.Buffer.cbBufSize &&
            (!opt.Buffer.pbBuf || !tt_mem_writable(opt.Buffer.pbBuf, opt.Buffer.cbBufSize)))
            return dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
        impl->decoded_buf = opt.Buffer.pbBuf;
        impl->decoded_cap = opt.Buffer.cbBufSize;
        impl->decoded_used = 0;
        return ASN1_SUCCESS_;
    case ASN1OPT_DEL_DECODED_BUFFER_:
        impl->decoded_buf = nullptr;
        impl->decoded_cap = 0;
        impl->decoded_used = 0;
        return ASN1_SUCCESS_;
    default:
        return dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
    }
}

static WINAPI ASN1error_e tt_ASN1_GetDecoderOption(ASN1decoding_t pDecoderInfo, ASN1optionparam_t *pOptParam)
{
    ASN1optionparam_t opt{};
    if (!valid_dec(pDecoderInfo) || !pOptParam || !tt_peek_copy(&opt, pOptParam, sizeof opt))
        return ASN1_ERR_BADARGS_;
    auto *impl = (DecoderImpl *)pDecoderInfo;
    switch (opt.eOption) {
    case ASN1OPT_GET_RULE_:
        opt.eRule = pDecoderInfo->eRule;
        return tt_poke_copy(pOptParam, &opt, sizeof opt) ? ASN1_SUCCESS_ : ASN1_ERR_BADARGS_;
    case ASN1OPT_GET_DECODED_BUFFER_SIZE_:
        opt.cbRequiredDecodedBufSize = impl->decoded_used;
        return tt_poke_copy(pOptParam, &opt, sizeof opt) ? ASN1_SUCCESS_ : ASN1_ERR_BADARGS_;
    default:
        return dec_set_err(pDecoderInfo, ASN1_ERR_BADARGS_);
    }
}

static WINAPI void tt_ASN1_CloseWorld(void *pWorld);
static WINAPI ASN1error_e tt_ASN1_CreateWorld(ASN1module_t pModule, void **ppWorld)
{
    if (!valid_mod(pModule) || !ppWorld || !tt_mem_writable(ppWorld, sizeof *ppWorld))
        return ASN1_ERR_BADARGS_;
    auto *w = (WorldImpl *)calloc(1, sizeof(WorldImpl));
    if (!w) return ASN1_ERR_MEMORY_;
    w->magic = 0x57524C44u;
    w->module = pModule;
    ASN1error_e e = tt_ASN1_CreateEncoder(pModule, &w->enc, nullptr, 0, nullptr);
    if (e < 0) { free(w); return e; }
    e = tt_ASN1_CreateDecoder(pModule, &w->dec, nullptr, 0, nullptr);
    if (e < 0) { tt_ASN1_CloseEncoder2(w->enc); free(w); return e; }
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (!tt::try_hash_insert_probe(g_worlds)) {
            l.unlock();
            tt_ASN1_CloseEncoder2(w->enc);
            tt_ASN1_CloseDecoder(w->dec);
            free(w);
            return ASN1_ERR_MEMORY_;
        }
        g_worlds.insert(w);
    }
    void *wptr = w;
    if (!tt_poke_copy(ppWorld, &wptr, sizeof wptr)) {
        tt_ASN1_CloseWorld(wptr);
        return ASN1_ERR_BADARGS_;
    }
    return ASN1_SUCCESS_;
}

static WINAPI void tt_ASN1_CloseWorld(void *pWorld)
{
    if (!pWorld) return;
    auto *w = (WorldImpl *)pWorld;
    bool owned = false;
    {
        tt::ScopedLock l(g_asn1_lock);
        auto it = g_worlds.find(w);
        if (it != g_worlds.end()) {
            g_worlds.erase(it);
            owned = true;
        }
    }
    if (owned) {
        if (w->enc) tt_ASN1_CloseEncoder2(w->enc);
        if (w->dec) tt_ASN1_CloseDecoder(w->dec);
        w->magic = 0;
        free(w);
    }
}

/* ============================================================================
 * Memory, Error, Abort/Done helpers
 * ============================================================================ */

static WINAPI ASN1error_e tt_ASN1EncSetError(ASN1encoding_t enc, ASN1error_e err)
{
    return enc_set_err(enc, err);
}

static WINAPI ASN1error_e tt_ASN1DecSetError(ASN1decoding_t dec, ASN1error_e err)
{
    return dec_set_err(dec, err);
}

static WINAPI void *tt_ASN1EncAlloc(ASN1encoding_t enc, ASN1uint32_t size)
{
    void *p = tracked_alloc(size);
    if (!p) enc_set_err(enc, ASN1_ERR_MEMORY_);
    return p;
}

static WINAPI void *tt_ASN1EncRealloc(ASN1encoding_t enc, void *ptr, ASN1uint32_t size)
{
    void *p = tracked_realloc(ptr, size);
    if (!p) enc_set_err(enc, ASN1_ERR_MEMORY_);
    return p;
}

static WINAPI void tt_ASN1EncFree(ASN1encoding_t enc, void *ptr)
{
    (void)enc;
    tracked_free(ptr);
}

static WINAPI void *tt_ASN1DecAlloc(ASN1decoding_t dec, ASN1uint32_t size)
{
    return dec_alloc_impl(dec, size);
}

static WINAPI void *tt_ASN1DecRealloc(ASN1decoding_t dec, void *ptr, ASN1uint32_t size)
{
    if (!ptr) return dec_alloc_impl(dec, size);
    if (dec && valid_dec(dec)) {
        auto *impl = (DecoderImpl *)dec;
        size_t old_used = impl->decoded_used;
        if (impl->decoded_buf && old_used <= impl->decoded_cap &&
            (const uint8_t *)ptr >= impl->decoded_buf &&
            (const uint8_t *)ptr < impl->decoded_buf + old_used) {
            size_t avail = (size_t)((impl->decoded_buf + old_used) - (const uint8_t *)ptr);
            void *np = dec_alloc_impl(dec, size);
            if (!np) return nullptr;
            size_t copy_n = size < avail ? size : avail;
            if (copy_n) memcpy(np, ptr, copy_n);
            return np;
        }
    }
    void *p = tracked_realloc(ptr, size);
    if (!p) dec_set_err(dec, ASN1_ERR_MEMORY_);
    return p;
}

static WINAPI void tt_ASN1DecFree(ASN1decoding_t dec, void *ptr)
{
    (void)dec;
    tracked_free(ptr);
}

static WINAPI void tt_ASN1Free(void *ptr)
{
    tracked_free(ptr);
}

static WINAPI void tt_ASN1DecAbort(ASN1decoding_t dec)
{
    if (valid_dec(dec)) {
        if (dec->err >= 0) dec->err = ASN1_ERR_INTERNAL_;
    }
}

static WINAPI void tt_ASN1EncAbort(ASN1encoding_t enc)
{
    if (valid_enc(enc)) {
        if (enc->err >= 0) enc->err = ASN1_ERR_INTERNAL_;
    }
}

static WINAPI void tt_ASN1DecDone(ASN1decoding_t dec)
{
    if (valid_dec(dec) && dec->buf && dec->pos && dec->pos >= dec->buf)
        dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
}

static WINAPI void tt_ASN1EncDone(ASN1encoding_t enc)
{
    if (valid_enc(enc) && enc->buf && enc->pos && enc->pos >= enc->buf)
        enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
}

/* ============================================================================
 * BER / DER / CER Primitive Encoders
 * ============================================================================ */

static WINAPI int tt_ASN1BEREncCheck(ASN1encoding_t enc, ASN1uint32_t noctets)
{
    return enc_ensure(enc, noctets) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncFlush(ASN1encoding_t enc)
{
    if (!valid_enc(enc)) return 0;
    if (enc->buf && enc->pos && enc->pos >= enc->buf)
        enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
    return 1;
}

static WINAPI int tt_ASN1BEREncTag(ASN1encoding_t enc, ASN1uint32_t tag)
{
    if (!valid_enc(enc)) return 0;
    return encode_tag_raw(enc, tag, false) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncLength(ASN1encoding_t enc, ASN1uint32_t len)
{
    if (!valid_enc(enc)) return 0;
    return encode_length_raw(enc, len) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncExplicitTag(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t *pLengthOffset)
{
    if (!valid_enc(enc) || !pLengthOffset || !tt_mem_writable(pLengthOffset, sizeof *pLengthOffset))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (!encode_tag_raw(enc, tag, true)) return 0;
    if (!enc_ensure(enc, 1)) return 0;
    *pLengthOffset = (ASN1uint32_t)(enc->pos - enc->buf);
    /* Windows msasn1.dll ASN1BEREncExplicitTag always writes definite length (even under CER). */
    return enc_put_byte(enc, 0x00u) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncEndOfContents(ASN1encoding_t enc, ASN1uint32_t LengthOffset)
{
    if (!valid_enc(enc) || !enc->buf || !enc->pos || enc->pos < enc->buf ||
        (size_t)(enc->pos - enc->buf) > enc->size)
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    size_t cur_len = (size_t)(enc->pos - enc->buf);
    if (LengthOffset >= cur_len) return enc_fail(enc, ASN1_ERR_BADARGS_);

    if (enc->eRule == ASN1_BER_RULE_CER_ && enc->buf[LengthOffset] == 0x80u) {
        static const uint8_t eoc[2] = { 0, 0 };
        return enc_put_bytes(enc, eoc, 2) ? 1 : 0;
    }

    size_t content_len = cur_len - ((size_t)LengthOffset + 1u);
    if (content_len > UINT32_MAX) return enc_fail(enc, ASN1_ERR_OVERFLOW_);
    if (content_len < 128u) {
        enc->buf[LengthOffset] = (uint8_t)content_len;
        enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
        return 1;
    }
    uint8_t lbuf[5];
    int n = 0;
    uint32_t v = (uint32_t)content_len;
    while (v > 0) {
        lbuf[4 - n] = (uint8_t)(v & 0xFFu);
        v >>= 8;
        n++;
    }
    lbuf[4 - n] = (uint8_t)(0x80u | n);
    if (!enc_ensure(enc, (size_t)n)) return 0;
    /* Recompute pointers after possible reallocation */
    memmove(enc->buf + LengthOffset + 1u + n, enc->buf + LengthOffset + 1u, content_len);
    memcpy(enc->buf + LengthOffset, lbuf + 4 - n, (size_t)(n + 1));
    enc->pos += n;
    enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
    return 1;
}

static WINAPI int tt_ASN1BEREncBool(ASN1encoding_t enc, ASN1uint32_t tag, ASN1bool_t val)
{
    if (!valid_enc(enc)) return 0;
    if (!encode_tag_raw(enc, tag ? tag : 0x01u, false)) return 0;
    uint8_t body[2] = { 1u, val ? (uint8_t)0xFFu : (uint8_t)0x00u };
    return enc_put_bytes(enc, body, 2) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncS32(ASN1encoding_t enc, ASN1uint32_t tag, ASN1int32_t val)
{
    if (!valid_enc(enc)) return 0;
    uint8_t bytes[4] = {
        (uint8_t)((uint32_t)val >> 24),
        (uint8_t)((uint32_t)val >> 16),
        (uint8_t)((uint32_t)val >> 8),
        (uint8_t)((uint32_t)val)
    };
    size_t i = 0;
    while (i < 3 && ((bytes[i] == 0x00u && !(bytes[i + 1] & 0x80u)) ||
                     (bytes[i] == 0xFFu && (bytes[i + 1] & 0x80u))))
        i++;
    size_t n = 4u - i;
    if (!encode_tag_raw(enc, tag ? tag : 0x02u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)n)) return 0;
    return enc_put_bytes(enc, bytes + i, n) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncU32(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t val)
{
    if (!valid_enc(enc)) return 0;
    uint8_t bytes[5] = {
        0x00u,
        (uint8_t)(val >> 24),
        (uint8_t)(val >> 16),
        (uint8_t)(val >> 8),
        (uint8_t)(val)
    };
    size_t i = 0;
    while (i < 4 && bytes[i] == 0x00u && !(bytes[i + 1] & 0x80u)) i++;
    size_t n = 5u - i;
    if (!encode_tag_raw(enc, tag ? tag : 0x02u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)n)) return 0;
    return enc_put_bytes(enc, bytes + i, n) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncSX(ASN1encoding_t enc, ASN1uint32_t tag, ASN1intx_t *val)
{
    if (!valid_enc(enc)) return 0;
    tt::TryBuf norm;
    if (!intx_read(val, norm)) return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (!encode_tag_raw(enc, tag ? tag : 0x02u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)norm.size())) return 0;
    return enc_put_bytes(enc, (const uint8_t *)norm.data(), norm.size()) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncDouble(ASN1encoding_t enc, ASN1uint32_t tag, double val)
{
    if (!valid_enc(enc)) return 0;
    ASN1uint32_t t = tag ? tag : 0x09u;
    if (!encode_tag_raw(enc, t, false)) return 0;
    if (std::isnan(val)) {
        uint8_t b[2] = { 1u, 0x42u };
        return enc_put_bytes(enc, b, 2) ? 1 : 0;
    }
    if (std::isinf(val)) {
        uint8_t b[2] = { 1u, val > 0 ? (uint8_t)0x40u : (uint8_t)0x41u };
        return enc_put_bytes(enc, b, 2) ? 1 : 0;
    }
    if (val == 0.0) {
        if (std::signbit(val)) {
            uint8_t b[2] = { 1u, 0x43u };
            return enc_put_bytes(enc, b, 2) ? 1 : 0;
        }
        return enc_put_byte(enc, 0x00u) ? 1 : 0;
    }
    bool neg = val < 0.0;
    double aval = neg ? -val : val;
    int exp2 = 0;
    double frac = std::frexp(aval, &exp2);
    /* Scale frac [0.5, 1.0) to 53-bit integer mantissa */
    uint64_t mant = (uint64_t)std::ldexp(frac, 53);
    int32_t e = exp2 - 53;
    /* Normalize mantissa so it is odd (DER canonical form) */
    while (mant && (mant & 1ull) == 0) {
        mant >>= 1;
        e++;
    }
    /* Encode exponent as minimal signed big-endian */
    uint8_t eb[4] = {
        (uint8_t)((uint32_t)e >> 24),
        (uint8_t)((uint32_t)e >> 16),
        (uint8_t)((uint32_t)e >> 8),
        (uint8_t)((uint32_t)e)
    };
    size_t ei = 0;
    while (ei < 3 && ((eb[ei] == 0x00u && !(eb[ei + 1] & 0x80u)) ||
                      (eb[ei] == 0xFFu && (eb[ei + 1] & 0x80u))))
        ei++;
    size_t elen = 4u - ei;

    /* Encode mantissa as minimal unsigned big-endian */
    uint8_t mb[8];
    for (int k = 7; k >= 0; k--) { mb[k] = (uint8_t)(mant & 0xFFu); mant >>= 8; }
    size_t mi = 0;
    while (mi < 7 && mb[mi] == 0) mi++;

    uint8_t hdr = (uint8_t)(0x80u | (neg ? 0x40u : 0x00u));
    std::vector<uint8_t> content;
    if (elen <= 3u) {
        hdr |= (uint8_t)(elen - 1u);
        content.push_back(hdr);
    } else {
        hdr |= 0x03u;
        content.push_back(hdr);
        content.push_back((uint8_t)elen);
    }
    content.insert(content.end(), eb + ei, eb + 4);
    content.insert(content.end(), mb + mi, mb + 8);
    if (!encode_length_raw(enc, (ASN1uint32_t)content.size())) return 0;
    return enc_put_bytes(enc, content.data(), content.size()) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncNull(ASN1encoding_t enc, ASN1uint32_t tag)
{
    if (!valid_enc(enc)) return 0;
    if (!encode_tag_raw(enc, tag ? tag : 0x05u, false)) return 0;
    return enc_put_byte(enc, 0x00u) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncRemoveZeroBits(ASN1uint32_t *pBitLen, ASN1octet_t *pbVal)
{
    if (!pBitLen || !tt_mem_writable(pBitLen, sizeof *pBitLen)) return 0;
    ASN1uint32_t n = *pBitLen;
    if (n == 0) return 1;
    uint64_t byte_len64 = ((uint64_t)n + 7ull) / 8ull;
    size_t byte_len = (size_t)byte_len64;
    if (!pbVal || !tt_mem_readable(pbVal, byte_len)) return 0;
    while (n > 0) {
        size_t bit_idx = n - 1u;
        uint8_t mask = (uint8_t)(0x80u >> (bit_idx & 7u));
        if (pbVal[bit_idx >> 3] & mask) break;
        n--;
    }
    *pBitLen = n;
    return 1;
}

static WINAPI int tt_ASN1BEREncBitString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t bitlen, ASN1octet_t *val)
{
    if (!valid_enc(enc)) return 0;
    size_t byte_len = (size_t)(((uint64_t)bitlen + 7ull) / 8ull);
    if (byte_len && (!val || !tt_mem_readable(val, byte_len))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    uint8_t unused = (uint8_t)((8u - (bitlen & 7u)) & 7u);
    if (!encode_tag_raw(enc, tag ? tag : 0x03u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)(byte_len + 1u))) return 0;
    if (!enc_put_byte(enc, unused)) return 0;
    if (byte_len > 1u && !enc_put_bytes(enc, val, byte_len - 1u)) return 0;
    if (byte_len > 0u) {
        uint8_t last = (uint8_t)(val[byte_len - 1u] & (0xFFu << unused));
        if (!enc_put_byte(enc, last)) return 0;
    }
    return 1;
}

static WINAPI int tt_ASN1CEREncBitString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t bitlen, ASN1octet_t *val)
{
    if (!valid_enc(enc)) return 0;
    size_t byte_len = (size_t)(((uint64_t)bitlen + 7ull) / 8ull);
    if (byte_len && (!val || !tt_mem_readable(val, byte_len))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (enc->eRule == ASN1_BER_RULE_CER_ && byte_len > 999u) {
        if (!encode_tag_raw(enc, tag ? tag : 0x03u, true)) return 0;
        if (!enc_put_byte(enc, 0x80u)) return 0;
        uint8_t unused = (uint8_t)((8u - (bitlen & 7u)) & 7u);
        size_t off = 0;
        while (off < byte_len) {
            size_t chunk = (byte_len - off > 999u) ? 999u : (byte_len - off);
            bool is_last = (off + chunk == byte_len);
            if (!encode_tag_raw(enc, 0x03u, false)) return 0;
            if (!encode_length_raw(enc, (ASN1uint32_t)(chunk + 1u))) return 0;
            if (!enc_put_byte(enc, is_last ? unused : 0u)) return 0;
            if (is_last && unused) {
                if (chunk > 1u && !enc_put_bytes(enc, val + off, chunk - 1u)) return 0;
                uint8_t last = (uint8_t)(val[off + chunk - 1u] & (0xFFu << unused));
                if (!enc_put_byte(enc, last)) return 0;
            } else {
                if (!enc_put_bytes(enc, val + off, chunk)) return 0;
            }
            off += chunk;
        }
        static const uint8_t eoc[2] = { 0, 0 };
        return enc_put_bytes(enc, eoc, 2) ? 1 : 0;
    }
    return tt_ASN1BEREncBitString(enc, tag, bitlen, val);
}

static WINAPI int tt_ASN1BEREncOctetString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1octet_t *val)
{
    return encode_string_ber_or_cer(enc, tag, 0x04u, val, len, false);
}

static WINAPI int tt_ASN1CEREncOctetString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1octet_t *val)
{
    return encode_string_ber_or_cer(enc, tag, 0x04u, val, len, true);
}

static WINAPI int tt_ASN1BEREncCharString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1char_t *val)
{
    return encode_string_ber_or_cer(enc, tag, 0x1Bu, (const uint8_t *)val, len, false);
}

static WINAPI int tt_ASN1CEREncCharString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1char_t *val)
{
    return encode_string_ber_or_cer(enc, tag, 0x1Bu, (const uint8_t *)val, len, true);
}

static WINAPI int tt_ASN1BEREncChar16String(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1char16_t *val)
{
    if (!valid_enc(enc)) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(len, 2u, &bytes) || bytes > UINT32_MAX)
        return enc_fail(enc, ASN1_ERR_LARGE_);
    if (len && (!val || !tt_mem_readable(val, bytes))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (bytes && !tt::can_alloc_hw(bytes)) return enc_fail(enc, ASN1_ERR_MEMORY_);
    std::unique_ptr<uint8_t, decltype(&free)> be(bytes ? (uint8_t *)malloc(bytes) : nullptr, free);
    if (bytes && !be) return enc_fail(enc, ASN1_ERR_MEMORY_);
    for (ASN1uint32_t i = 0; i < len; i++) {
        be.get()[2u * i]     = (uint8_t)(val[i] >> 8);
        be.get()[2u * i + 1] = (uint8_t)(val[i] & 0xFFu);
    }
    return encode_string_ber_or_cer(enc, tag, 0x1Eu, be.get(), bytes, false);
}

static WINAPI int tt_ASN1CEREncChar16String(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1char16_t *val)
{
    if (!valid_enc(enc)) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(len, 2u, &bytes) || bytes > UINT32_MAX)
        return enc_fail(enc, ASN1_ERR_LARGE_);
    if (len && (!val || !tt_mem_readable(val, bytes))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (bytes && !tt::can_alloc_hw(bytes)) return enc_fail(enc, ASN1_ERR_MEMORY_);
    std::unique_ptr<uint8_t, decltype(&free)> be(bytes ? (uint8_t *)malloc(bytes) : nullptr, free);
    if (bytes && !be) return enc_fail(enc, ASN1_ERR_MEMORY_);
    for (ASN1uint32_t i = 0; i < len; i++) {
        be.get()[2u * i]     = (uint8_t)(val[i] >> 8);
        be.get()[2u * i + 1] = (uint8_t)(val[i] & 0xFFu);
    }
    return encode_string_ber_or_cer(enc, tag, 0x1Eu, be.get(), bytes, true);
}

static WINAPI int tt_ASN1BEREncChar32String(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1char32_t *val)
{
    if (!valid_enc(enc)) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(len, 4u, &bytes) || bytes > UINT32_MAX)
        return enc_fail(enc, ASN1_ERR_LARGE_);
    if (len && (!val || !tt_mem_readable(val, bytes))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (bytes && !tt::can_alloc_hw(bytes)) return enc_fail(enc, ASN1_ERR_MEMORY_);
    std::unique_ptr<uint8_t, decltype(&free)> be(bytes ? (uint8_t *)malloc(bytes) : nullptr, free);
    if (bytes && !be) return enc_fail(enc, ASN1_ERR_MEMORY_);
    for (ASN1uint32_t i = 0; i < len; i++) {
        be.get()[4u * i]     = (uint8_t)(val[i] >> 24);
        be.get()[4u * i + 1] = (uint8_t)(val[i] >> 16);
        be.get()[4u * i + 2] = (uint8_t)(val[i] >> 8);
        be.get()[4u * i + 3] = (uint8_t)(val[i] & 0xFFu);
    }
    return encode_string_ber_or_cer(enc, tag, 0x1Cu, be.get(), bytes, false);
}

static WINAPI int tt_ASN1CEREncChar32String(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t len, ASN1char32_t *val)
{
    if (!valid_enc(enc)) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(len, 4u, &bytes) || bytes > UINT32_MAX)
        return enc_fail(enc, ASN1_ERR_LARGE_);
    if (len && (!val || !tt_mem_readable(val, bytes))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (bytes && !tt::can_alloc_hw(bytes)) return enc_fail(enc, ASN1_ERR_MEMORY_);
    std::unique_ptr<uint8_t, decltype(&free)> be(bytes ? (uint8_t *)malloc(bytes) : nullptr, free);
    if (bytes && !be) return enc_fail(enc, ASN1_ERR_MEMORY_);
    for (ASN1uint32_t i = 0; i < len; i++) {
        be.get()[4u * i]     = (uint8_t)(val[i] >> 24);
        be.get()[4u * i + 1] = (uint8_t)(val[i] >> 16);
        be.get()[4u * i + 2] = (uint8_t)(val[i] >> 8);
        be.get()[4u * i + 3] = (uint8_t)(val[i] & 0xFFu);
    }
    return encode_string_ber_or_cer(enc, tag, 0x1Cu, be.get(), bytes, true);
}

static WINAPI int tt_ASN1BEREncMultibyteString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1charstring_t *val)
{
    ASN1charstring_t s{};
    if (!valid_enc(enc) || !val || !tt_peek_copy(&s, val, sizeof s))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    return encode_string_ber_or_cer(enc, tag, 0x1Bu, (const uint8_t *)s.value, s.length, false);
}

static WINAPI int tt_ASN1CEREncMultibyteString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1charstring_t *val)
{
    ASN1charstring_t s{};
    if (!valid_enc(enc) || !val || !tt_peek_copy(&s, val, sizeof s))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    return encode_string_ber_or_cer(enc, tag, 0x1Bu, (const uint8_t *)s.value, s.length, true);
}

static WINAPI int tt_ASN1BEREncZeroMultibyteString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1ztcharstring_t val)
{
    if (!valid_enc(enc)) return 0;
    if (!val) return encode_string_ber_or_cer(enc, tag, 0x1Bu, nullptr, 0, false);
    size_t len = 0;
    if (!tt_peek_len(val, &len)) return enc_fail(enc, ASN1_ERR_BADARGS_);
    return encode_string_ber_or_cer(enc, tag, 0x1Bu, (const uint8_t *)val, len, false);
}

static WINAPI int tt_ASN1CEREncZeroMultibyteString(ASN1encoding_t enc, ASN1uint32_t tag, ASN1ztcharstring_t val)
{
    if (!valid_enc(enc)) return 0;
    if (!val) return encode_string_ber_or_cer(enc, tag, 0x1Bu, nullptr, 0, true);
    size_t len = 0;
    if (!tt_peek_len(val, &len)) return enc_fail(enc, ASN1_ERR_BADARGS_);
    return encode_string_ber_or_cer(enc, tag, 0x1Bu, (const uint8_t *)val, len, true);
}

static WINAPI int tt_ASN1BEREncUTF8String(ASN1encoding_t enc, ASN1uint32_t tag, ASN1uint32_t length, WCHAR *value)
{
    if (!valid_enc(enc)) return 0;
    size_t wbytes = 0;
    if (!tt::checked_mul<size_t>(length, sizeof(WCHAR), &wbytes))
        return enc_fail(enc, ASN1_ERR_LARGE_);
    if (length && (!value || !tt_mem_readable(value, wbytes))) return enc_fail(enc, ASN1_ERR_BADARGS_);
    std::string u8;
    if (length && !tt_u16_to_utf8_strict(value, length, u8)) return enc_fail(enc, ASN1_ERR_UTF8_);
    return encode_string_ber_or_cer(enc, tag, 0x0Cu, (const uint8_t *)u8.data(), u8.size(), false);
}

static WINAPI int tt_ASN1BEREncObjectIdentifier(ASN1encoding_t enc, ASN1uint32_t tag, ASN1objectidentifier_t *val)
{
    if (!valid_enc(enc) || !val || !tt_mem_readable(val, sizeof *val))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    std::vector<uint32_t> arcs;
    ASN1objectidentifier_t cur = *val;
    while (cur) {
        if (arcs.size() >= MAX_OID_ARCS || !tt_mem_readable(cur, sizeof *cur))
            return enc_fail(enc, ASN1_ERR_CORRUPT_);
        arcs.push_back(cur->value);
        cur = cur->next;
    }
    std::vector<uint8_t> wire;
    if (!encode_oid_arcs(arcs.data(), arcs.size(), wire))
        return enc_fail(enc, ASN1_ERR_CORRUPT_);
    if (!encode_tag_raw(enc, tag ? tag : 0x06u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)wire.size())) return 0;
    return enc_put_bytes(enc, wire.data(), wire.size()) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncObjectIdentifier2(ASN1encoding_t enc, ASN1uint32_t tag, ASN1objectidentifier2_t *val)
{
    if (!valid_enc(enc) || !val || !tt_mem_readable(val, sizeof *val))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (val->count < 2 || val->count > 16) return enc_fail(enc, ASN1_ERR_CORRUPT_);
    std::vector<uint8_t> wire;
    if (!encode_oid_arcs(val->value, val->count, wire))
        return enc_fail(enc, ASN1_ERR_CORRUPT_);
    if (!encode_tag_raw(enc, tag ? tag : 0x06u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)wire.size())) return 0;
    return enc_put_bytes(enc, wire.data(), wire.size()) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncEoid(ASN1encoding_t enc, ASN1uint32_t tag, ASN1encodedOID_t *val)
{
    ASN1encodedOID_t vs{};
    if (!valid_enc(enc) || !val || !tt_peek_copy(&vs, val, sizeof vs))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (vs.length == 0 || !vs.value || !tt_mem_readable(vs.value, vs.length))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    if (!encode_tag_raw(enc, tag ? tag : 0x06u, false)) return 0;
    if (!encode_length_raw(enc, vs.length)) return 0;
    return enc_put_bytes(enc, vs.value, vs.length) ? 1 : 0;
}

static WINAPI int tt_ASN1BERDotVal2Eoid(ASN1encoding_t enc, char *pszDotVal, ASN1encodedOID_t *pOut)
{
    if (!pszDotVal || !pOut || !tt_mem_writable(pOut, sizeof *pOut))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    std::string dot;
    bool oom = false;
    if (!tt_peek_guest_astr(pszDotVal, dot, false, &oom))
        return enc_fail(enc, oom ? ASN1_ERR_MEMORY_ : ASN1_ERR_BADARGS_);
    size_t slen = dot.size();
    if (slen == 0)
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    std::vector<uint32_t> arcs;
    size_t i = 0;
    while (i < slen) {
        if (arcs.size() >= MAX_OID_ARCS) return enc_fail(enc, ASN1_ERR_CORRUPT_);
        if (dot[i] < '0' || dot[i] > '9') return enc_fail(enc, ASN1_ERR_CORRUPT_);
        uint64_t v = 0;
        while (i < slen && dot[i] >= '0' && dot[i] <= '9') {
            v = v * 10ull + (uint64_t)(dot[i] - '0');
            if (v > UINT32_MAX) return enc_fail(enc, ASN1_ERR_LARGE_);
            i++;
        }
        if (!tt::try_vec_grow(arcs, arcs.size() + 1u)) return enc_fail(enc, ASN1_ERR_MEMORY_);
        arcs.push_back((uint32_t)v);
        if (i < slen) {
            if (dot[i] != '.' || i + 1 >= slen) return enc_fail(enc, ASN1_ERR_CORRUPT_);
            i++;
        }
    }
    std::vector<uint8_t> wire;
    if (!encode_oid_arcs(arcs.data(), arcs.size(), wire) || wire.size() > UINT16_MAX)
        return enc_fail(enc, ASN1_ERR_CORRUPT_);
    auto *buf = (ASN1octet_t *)tracked_alloc(wire.size());
    if (!buf) return enc_fail(enc, ASN1_ERR_MEMORY_);
    memcpy(buf, wire.data(), wire.size());
    ASN1encodedOID_t res{};
    res.length = (ASN1uint16_t)wire.size();
    res.value = buf;
    if (!tt_poke_copy(pOut, &res, sizeof res)) {
        tracked_free(buf);
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    }
    return 1;
}

static WINAPI int tt_ASN1BEREoid2DotVal(ASN1decoding_t dec, ASN1encodedOID_t *pIn, char **ppszDotVal)
{
    ASN1encodedOID_t in{};
    if (!pIn || !tt_peek_copy(&in, pIn, sizeof in) || !ppszDotVal || !tt_mem_writable(ppszDotVal, sizeof *ppszDotVal))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    *ppszDotVal = nullptr;
    if (in.length == 0 || !in.value || !tt_mem_readable(in.value, in.length))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    std::vector<uint32_t> arcs;
    if (!decode_oid_bytes(in.value, in.length, arcs))
        return dec_fail(dec, ASN1_ERR_CORRUPT_);
    std::string s;
    for (size_t i = 0; i < arcs.size(); i++) {
        if (i) s.push_back('.');
        char num[16];
        snprintf(num, sizeof num, "%u", arcs[i]);
        s.append(num);
    }
    char *out = (char *)dec_alloc_impl(dec, s.size() + 1u);
    if (!out) return 0;
    memcpy(out, s.c_str(), s.size() + 1u);
    *ppszDotVal = out;
    return 1;
}

static WINAPI void tt_ASN1BEREoid_free(ASN1encodedOID_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static int encode_gentime_impl(ASN1encoding_t enc, ASN1uint32_t tag, ASN1generalizedtime_t *val, bool force_canonical)
{
    if (!valid_enc(enc) || !val || !tt_mem_readable(val, sizeof *val))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    bool canonical = force_canonical || (enc->eRule == ASN1_BER_RULE_DER_ || enc->eRule == ASN1_BER_RULE_CER_);
    if (val->year > 9999 || val->month < 1 || val->month > 12 || val->day < 1 || val->day > 31 ||
        val->hour > 23 || val->minute > 59 || val->second > 59 || val->millisecond > 999 ||
        val->diff < -1439 || val->diff > 1439)
        return enc_fail(enc, ASN1_ERR_CORRUPT_);

    int year = val->year;
    uint8_t month = val->month, day = val->day, hour = val->hour, minute = val->minute, second = val->second;
    bool universal = val->universal != 0;
    int16_t diff = val->diff;
    if (canonical && !universal) {
        normalize_utc(year, month, day, hour, minute, second, diff);
        if (year < 0 || year > 9999) return enc_fail(enc, ASN1_ERR_CORRUPT_);
        universal = true;
        diff = 0;
    }

    char buf[40];
    int n = snprintf(buf, sizeof buf, "%04d%02u%02u%02u%02u%02u", year, month, day, hour, minute, second);
    if (val->millisecond > 0) {
        char frac[8];
        snprintf(frac, sizeof frac, ".%03u", val->millisecond);
        size_t flen = 4;
        while (flen > 1 && frac[flen - 1] == '0') flen--;
        memcpy(buf + n, frac, flen);
        n += (int)flen;
    }
    if (universal) {
        buf[n++] = 'Z';
    } else if (diff != 0) {
        int absd = diff < 0 ? -diff : diff;
        n += snprintf(buf + n, sizeof(buf) - (size_t)n, "%c%02d%02d",
                      diff < 0 ? '-' : '+', absd / 60, absd % 60);
    }
    if (!encode_tag_raw(enc, tag ? tag : 0x18u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)n)) return 0;
    return enc_put_bytes(enc, buf, (size_t)n) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncGeneralizedTime(ASN1encoding_t enc, ASN1uint32_t tag, ASN1generalizedtime_t *val)
{
    return encode_gentime_impl(enc, tag, val, false);
}

static WINAPI int tt_ASN1CEREncGeneralizedTime(ASN1encoding_t enc, ASN1uint32_t tag, ASN1generalizedtime_t *val)
{
    return encode_gentime_impl(enc, tag, val, true);
}

static int encode_utctime_impl(ASN1encoding_t enc, ASN1uint32_t tag, ASN1utctime_t *val, bool force_canonical)
{
    if (!valid_enc(enc) || !val || !tt_mem_readable(val, sizeof *val))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    bool canonical = force_canonical || (enc->eRule == ASN1_BER_RULE_DER_ || enc->eRule == ASN1_BER_RULE_CER_);
    if (val->year > 99 || val->month < 1 || val->month > 12 || val->day < 1 || val->day > 31 ||
        val->hour > 23 || val->minute > 59 || val->second > 59 ||
        val->diff < -1439 || val->diff > 1439)
        return enc_fail(enc, ASN1_ERR_CORRUPT_);

    int year = (val->year >= 50) ? (1900 + val->year) : (2000 + val->year);
    uint8_t month = val->month, day = val->day, hour = val->hour, minute = val->minute, second = val->second;
    bool universal = val->universal != 0;
    int16_t diff = val->diff;
    if (canonical && !universal) {
        normalize_utc(year, month, day, hour, minute, second, diff);
        universal = true;
        diff = 0;
    }
    unsigned yy = (unsigned)(year % 100);
    char buf[32];
    int n = snprintf(buf, sizeof buf, "%02u%02u%02u%02u%02u%02u", yy, month, day, hour, minute, second);
    if (universal) {
        buf[n++] = 'Z';
    } else if (diff != 0) {
        int absd = diff < 0 ? -diff : diff;
        n += snprintf(buf + n, sizeof(buf) - (size_t)n, "%c%02d%02d",
                      diff < 0 ? '-' : '+', absd / 60, absd % 60);
    } else {
        buf[n++] = 'Z';
    }
    if (!encode_tag_raw(enc, tag ? tag : 0x17u, false)) return 0;
    if (!encode_length_raw(enc, (ASN1uint32_t)n)) return 0;
    return enc_put_bytes(enc, buf, (size_t)n) ? 1 : 0;
}

static WINAPI int tt_ASN1BEREncUTCTime(ASN1encoding_t enc, ASN1uint32_t tag, ASN1utctime_t *val)
{
    return encode_utctime_impl(enc, tag, val, false);
}

static WINAPI int tt_ASN1CEREncUTCTime(ASN1encoding_t enc, ASN1uint32_t tag, ASN1utctime_t *val)
{
    return encode_utctime_impl(enc, tag, val, true);
}

static WINAPI int tt_ASN1BEREncOpenType(ASN1encoding_t enc, ASN1open_t *val)
{
    if (!valid_enc(enc) || !val || !tt_mem_readable(val, sizeof *val))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    ASN1open_t op = *val;
    if (op.length && (!op.encoded || !tt_mem_readable(op.encoded, op.length)))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    return enc_put_bytes(enc, op.encoded, op.length) ? 1 : 0;
}

/* ---- DER/CER SET OF canonical sorting block ---- */
static bool flush_cer_blk_cur(CerBlock *blk, bool push_empty)
{
    if (!blk->cur) return true;
    bool ok = true;
    if (valid_enc(&blk->cur->pub)) {
        ASN1encoding_t cur = &blk->cur->pub;
        if (cur->buf && cur->pos && cur->pos >= cur->buf && (size_t)(cur->pos - cur->buf) <= cur->size) {
            size_t n = (size_t)(cur->pos - cur->buf);
            tt::TryBuf tb;
            if (n && !tb.append(cur->buf, n)) ok = false;
            else blk->elements.push_back(std::move(tb));
        } else if (push_empty) {
            blk->elements.emplace_back();
        }
        tt_ASN1_CloseEncoder2(cur);
    }
    blk->cur = nullptr;
    return ok;
}

static WINAPI int tt_ASN1CEREncBeginBlk(ASN1encoding_t enc, ASN1blocktype_e eBlkType, void **ppBlk)
{
    void *zero = nullptr;
    if (!valid_enc(enc) || !ppBlk || !tt_poke_copy(ppBlk, &zero, sizeof zero))
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    auto *blk = new (std::nothrow) CerBlock();
    if (!blk) return enc_fail(enc, ASN1_ERR_MEMORY_);
    blk->parent = enc;
    blk->type = eBlkType;
    blk->cur = nullptr;
    bool inserted = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (tt::try_hash_insert_probe(g_blocks)) {
            g_blocks.insert(blk);
            inserted = true;
        }
    }
    if (!inserted) {
        delete blk;
        return enc_fail(enc, ASN1_ERR_MEMORY_);
    }
    void *bptr = blk;
    if (!tt_poke_copy(ppBlk, &bptr, sizeof bptr)) {
        bool owned = false;
        { tt::SysvScopedLock l(g_asn1_lock); owned = g_blocks.erase(blk) != 0; }
        if (owned) delete blk;
        return enc_fail(enc, ASN1_ERR_BADARGS_);
    }
    return 1;
}

static WINAPI int tt_ASN1CEREncNewBlkElement(void *pBlk, ASN1encoding_t *enc2)
{
    if (!pBlk || !enc2 || !tt_mem_writable(enc2, sizeof *enc2)) return 0;
    auto *blk = (CerBlock *)pBlk;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (g_blocks.find(blk) == g_blocks.end()) return 0;
    }
    if (!valid_enc(blk->parent)) return 0;
    if (!flush_cer_blk_cur(blk, false)) return 0;
    ASN1encoding_t sub = nullptr;
    if (tt_ASN1_CreateEncoder(blk->parent->module, &sub, nullptr, 0, blk->parent) != ASN1_SUCCESS_)
        return 0;
    sub->eRule = blk->parent->eRule;
    blk->cur = (EncoderImpl *)sub;
    if (!tt_poke_copy(enc2, &sub, sizeof sub)) {
        {
            tt::SysvScopedLock l(g_asn1_lock);
            if (g_blocks.find(blk) != g_blocks.end() && blk->cur == (EncoderImpl *)sub)
                blk->cur = nullptr;
        }
        tt_ASN1_CloseEncoder2(sub);
        return 0;
    }
    return 1;
}

static WINAPI int tt_ASN1CEREncFlushBlkElement(void *pBlk)
{
    if (!pBlk) return 0;
    auto *blk = (CerBlock *)pBlk;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        if (g_blocks.find(blk) == g_blocks.end()) return 0;
    }
    return flush_cer_blk_cur(blk, true) ? 1 : 0;
}

static WINAPI int tt_ASN1CEREncEndBlk(void *pBlk)
{
    if (!pBlk) return 0;
    auto *blk = (CerBlock *)pBlk;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_asn1_lock);
        auto it = g_blocks.find(blk);
        if (it != g_blocks.end()) {
            g_blocks.erase(it);
            owned = true;
        }
    }
    if (!owned) return 0;
    int ok = flush_cer_blk_cur(blk, false) ? 1 : 0;
    if (ok && valid_enc(blk->parent)) {
        std::sort(blk->elements.begin(), blk->elements.end(), [](const tt::TryBuf &a, const tt::TryBuf &b) {
            size_t m = a.size() < b.size() ? a.size() : b.size();
            int r = m ? memcmp(a.data(), b.data(), m) : 0;
            return r ? r < 0 : a.size() < b.size();
        });
        for (const auto &el : blk->elements) {
            if (el.size() && !enc_put_bytes(blk->parent, (const uint8_t *)el.data(), el.size())) {
                ok = 0;
                break;
            }
        }
    } else {
        ok = 0;
    }
    delete blk;
    return ok;
}

/* ============================================================================
 * BER / DER / CER Primitive Decoders
 * ============================================================================ */

static WINAPI int tt_ASN1BERDecCheck(ASN1decoding_t dec, ASN1uint32_t len)
{
    size_t rem = 0;
    if (!dec_remaining(dec, &rem)) return dec_fail(dec, ASN1_ERR_BADARGS_);
    if (len > rem) return dec_fail(dec, ASN1_ERR_EOD_);
    return 1;
}

static WINAPI int tt_ASN1BERDecFlush(ASN1decoding_t dec)
{
    if (!valid_dec(dec)) return 0;
    if (dec->buf && dec->pos && dec->pos >= dec->buf)
        dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
    return 1;
}

static WINAPI int tt_ASN1BERDecPeekTag(ASN1decoding_t dec, ASN1uint32_t *tag)
{
    if (!valid_dec(dec) || !tag || !tt_mem_writable(tag, sizeof *tag))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    return decode_tag_raw(dec, tag, nullptr, false) ? 1 : 0;
}

static WINAPI int tt_ASN1BERDecTag(ASN1decoding_t dec, ASN1uint32_t tag, ASN1uint32_t *constructed)
{
    if (!valid_dec(dec)) return 0;
    if (constructed && !tt_mem_writable(constructed, sizeof *constructed))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    bool cons = false;
    if (!expect_tag(dec, tag, &cons)) return 0;
    if (constructed) *constructed = cons ? 1u : 0u;
    return 1;
}

static WINAPI int tt_ASN1BERDecLength(ASN1decoding_t dec, ASN1uint32_t *len, ASN1uint32_t *infinite)
{
    if (!valid_dec(dec)) return 0;
    if (len && !tt_mem_writable(len, sizeof *len)) return dec_fail(dec, ASN1_ERR_BADARGS_);
    if (infinite && !tt_mem_writable(infinite, sizeof *infinite)) return dec_fail(dec, ASN1_ERR_BADARGS_);
    return decode_length_raw(dec, len, infinite) ? 1 : 0;
}

static WINAPI int tt_ASN1BERDecExplicitTag(ASN1decoding_t dec, ASN1uint32_t tag,
                                           ASN1decoding_t *dd, ASN1octet_t **di)
{
    if (!valid_dec(dec)) return 0;
    if (dd && !tt_mem_writable(dd, sizeof *dd)) return dec_fail(dec, ASN1_ERR_BADARGS_);
    if (di && !tt_mem_writable(di, sizeof *di)) return dec_fail(dec, ASN1_ERR_BADARGS_);
    auto *impl = (DecoderImpl *)dec;

    const ASN1octet_t *saved = dec->pos;
    bool cons = false;
    if (!expect_tag(dec, tag, &cons)) return 0;
    if (!cons) { dec->pos = (ASN1octet_t *)saved; return dec_fail(dec, ASN1_ERR_BADTAG_); }

    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) { dec->pos = (ASN1octet_t *)saved; return 0; }

    ASN1octet_t *end_ptr = nullptr;
    if (!inf) {
        size_t rem = 0;
        if (!dec_remaining(dec, &rem) || len > rem) {
            dec->pos = (ASN1octet_t *)saved;
            return dec_fail(dec, ASN1_ERR_EOD_);
        }
        end_ptr = dec->pos + len;
    }
    if (!dec_limit_push(impl, inf ? dec_end(dec) : end_ptr)) {
        dec->pos = (ASN1octet_t *)saved;
        return dec_fail(dec, ASN1_ERR_MEMORY_);
    }
    if ((dd && !tt_poke(dd, dec)) || (di && !tt_poke(di, end_ptr))) {
        impl->limit_depth--;
        dec->pos = (ASN1octet_t *)saved;
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    }
    return 1;
}

static WINAPI int tt_ASN1BERDecNotEndOfContents(ASN1decoding_t dec, ASN1octet_t *di)
{
    if (!valid_dec(dec) || !dec->pos) return 0;
    size_t rem = 0;
    if (!dec_remaining(dec, &rem)) return 0;
    if (di) return dec->pos < di ? 1 : 0;
    if (rem < 2) return 0;
    return (dec->pos[0] == 0 && dec->pos[1] == 0) ? 0 : 1;
}

static WINAPI int tt_ASN1BERDecEndOfContents(ASN1decoding_t dec, ASN1decoding_t dd, ASN1octet_t *di)
{
    if (!valid_dec(dec)) return 0;
    if (dd && dd != dec && !valid_dec(dd)) return dec_fail(dec, ASN1_ERR_BADARGS_);
    auto *impl = (DecoderImpl *)dec;
    if (impl->limit_depth > 0) impl->limit_depth--;
    if (di) {
        if (!dec->buf || !dec->pos || di < dec->buf || di > dec_end(dec))
            return dec_fail(dec, ASN1_ERR_BADARGS_);
        /* Definite-length container must be consumed completely (Win11 returns ASN1_ERR_CORRUPT on leftover bytes). */
        if (dec->pos != di) return dec_fail(dec, ASN1_ERR_CORRUPT_);
        return 1;
    }
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || rem < 2) return dec_fail(dec, ASN1_ERR_EOD_);
    if (dec->pos[0] != 0 || dec->pos[1] != 0) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    dec->pos += 2;
    return 1;
}

static WINAPI int tt_ASN1BERDecSkip(ASN1decoding_t dec)
{
    if (!valid_dec(dec)) return 0;
    return skip_tlv(dec, 0) ? 1 : 0;
}

static WINAPI int tt_ASN1BERDecBool(ASN1decoding_t dec, ASN1uint32_t tag, ASN1bool_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    bool cons = false;
    if (!expect_tag(dec, tag ? tag : 0x01u, &cons)) return 0;
    if (cons) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) return 0;
    if (inf || len != 1u) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || rem < 1) return dec_fail(dec, ASN1_ERR_EOD_);
    *val = (*dec->pos++ != 0) ? 1u : 0u;
    return 1;
}

static WINAPI int tt_ASN1BERDecS8Val(ASN1decoding_t dec, ASN1uint32_t tag, ASN1int8_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    const ASN1octet_t *p = nullptr; ASN1uint32_t len = 0;
    if (!decode_int_bytes(dec, tag, &p, &len)) return 0;
    int64_t v = 0;
    if (!decode_signed_range(p, len, INT8_MIN, INT8_MAX, &v)) return dec_fail(dec, ASN1_ERR_LARGE_);
    *val = (ASN1int8_t)v;
    return 1;
}

static WINAPI int tt_ASN1BERDecS16Val(ASN1decoding_t dec, ASN1uint32_t tag, ASN1int16_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    const ASN1octet_t *p = nullptr; ASN1uint32_t len = 0;
    if (!decode_int_bytes(dec, tag, &p, &len)) return 0;
    int64_t v = 0;
    if (!decode_signed_range(p, len, INT16_MIN, INT16_MAX, &v)) return dec_fail(dec, ASN1_ERR_LARGE_);
    *val = (ASN1int16_t)v;
    return 1;
}

static WINAPI int tt_ASN1BERDecS32Val(ASN1decoding_t dec, ASN1uint32_t tag, ASN1int32_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    const ASN1octet_t *p = nullptr; ASN1uint32_t len = 0;
    if (!decode_int_bytes(dec, tag, &p, &len)) return 0;
    int64_t v = 0;
    if (!decode_signed_range(p, len, INT32_MIN, INT32_MAX, &v)) return dec_fail(dec, ASN1_ERR_LARGE_);
    *val = (ASN1int32_t)v;
    return 1;
}

static WINAPI int tt_ASN1BERDecU8Val(ASN1decoding_t dec, ASN1uint32_t tag, ASN1uint8_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    const ASN1octet_t *p = nullptr; ASN1uint32_t len = 0;
    if (!decode_int_bytes(dec, tag, &p, &len)) return 0;
    uint64_t v = 0;
    if (!decode_unsigned_range(p, len, UINT8_MAX, &v)) return dec_fail(dec, ASN1_ERR_LARGE_);
    *val = (ASN1uint8_t)v;
    return 1;
}

static WINAPI int tt_ASN1BERDecU16Val(ASN1decoding_t dec, ASN1uint32_t tag, ASN1uint16_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    const ASN1octet_t *p = nullptr; ASN1uint32_t len = 0;
    if (!decode_int_bytes(dec, tag, &p, &len)) return 0;
    uint64_t v = 0;
    if (!decode_unsigned_range(p, len, UINT16_MAX, &v)) return dec_fail(dec, ASN1_ERR_LARGE_);
    *val = (ASN1uint16_t)v;
    return 1;
}

static WINAPI int tt_ASN1BERDecU32Val(ASN1decoding_t dec, ASN1uint32_t tag, ASN1uint32_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    const ASN1octet_t *p = nullptr; ASN1uint32_t len = 0;
    if (!decode_int_bytes(dec, tag, &p, &len)) return 0;
    uint64_t v = 0;
    if (!decode_unsigned_range(p, len, UINT32_MAX, &v)) return dec_fail(dec, ASN1_ERR_LARGE_);
    *val = (ASN1uint32_t)v;
    return 1;
}

static WINAPI int tt_ASN1BERDecSXVal(ASN1decoding_t dec, ASN1uint32_t tag, ASN1intx_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    const ASN1octet_t *p = nullptr; ASN1uint32_t len = 0;
    if (!decode_int_bytes(dec, tag, &p, &len)) return 0;
    auto *buf = (ASN1octet_t *)dec_alloc_impl(dec, len);
    if (!buf) return 0;
    memcpy(buf, p, len);
    val->length = len;
    val->value = buf;
    return 1;
}

static WINAPI int tt_ASN1BERDecDouble(ASN1decoding_t dec, ASN1uint32_t tag, double *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    bool cons = false;
    if (!expect_tag(dec, tag ? tag : 0x09u, &cons)) return 0;
    if (cons) return dec_fail(dec, ASN1_ERR_BADREAL_);
    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) return 0;
    if (inf) return dec_fail(dec, ASN1_ERR_BADREAL_);
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || len > rem) return dec_fail(dec, ASN1_ERR_EOD_);
    const ASN1octet_t *p = dec->pos;
    dec->pos += len;

    if (len == 0) { *val = 0.0; return 1; }
    uint8_t hdr = p[0];
    if ((hdr & 0xC0u) == 0x40u) {
        if (len != 1) return dec_fail(dec, ASN1_ERR_BADREAL_);
        switch (hdr) {
        case 0x40u: *val = std::numeric_limits<double>::infinity(); return 1;
        case 0x41u: *val = -std::numeric_limits<double>::infinity(); return 1;
        case 0x42u: *val = std::numeric_limits<double>::quiet_NaN(); return 1;
        case 0x43u: *val = -0.0; return 1;
        default: return dec_fail(dec, ASN1_ERR_BADREAL_);
        }
    }
    if (hdr & 0x80u) {
        /* Binary encoding */
        bool neg = (hdr & 0x40u) != 0;
        uint32_t base_shift = 1u;
        switch ((hdr >> 4) & 3u) {
        case 0: base_shift = 1u; break; /* base 2 */
        case 1: base_shift = 3u; break; /* base 8 */
        case 2: base_shift = 4u; break; /* base 16 */
        default: return dec_fail(dec, ASN1_ERR_BADREAL_);
        }
        uint32_t scale = (hdr >> 2) & 3u;
        size_t off = 1;
        size_t elen = 0;
        switch (hdr & 3u) {
        case 0: elen = 1; break;
        case 1: elen = 2; break;
        case 2: elen = 3; break;
        case 3:
            if (off >= len) return dec_fail(dec, ASN1_ERR_BADREAL_);
            elen = p[off++];
            if (elen == 0 || elen > 4) return dec_fail(dec, ASN1_ERR_BADREAL_);
            break;
        }
        if (off >= len || elen >= len - off) return dec_fail(dec, ASN1_ERR_BADREAL_);
        int64_t exp_val = 0;
        if (!decode_signed_range(p + off, (ASN1uint32_t)elen, -100000, 100000, &exp_val))
            return dec_fail(dec, ASN1_ERR_BADREAL_);
        off += elen;
        size_t mlen = len - off;
        if (mlen == 0 || mlen > 8) return dec_fail(dec, ASN1_ERR_BADREAL_);
        uint64_t mant = 0;
        for (size_t i = 0; i < mlen; i++) mant = (mant << 8) | p[off + i];
        int total_exp = (int)(exp_val * (int64_t)base_shift + (int64_t)scale);
        double d = std::ldexp((double)mant, total_exp);
        *val = neg ? -d : d;
        return 1;
    }
    /* Decimal ISO 6093 NR1/NR2/NR3 */
    if (hdr < 1 || hdr > 3) return dec_fail(dec, ASN1_ERR_BADREAL_);
    char sbo[130];
    tt::TryBuf dyn;
    size_t slen = len - 1u;
    char *buf = sbo;
    if (slen >= sizeof(sbo)) {
        if (!dyn.resize(slen + 1u)) return dec_fail(dec, ASN1_ERR_MEMORY_);
        buf = dyn.data();
    }
    for (size_t i = 0; i < slen; i++) {
        char c = (char)p[1 + i];
        if (c == '\0') return dec_fail(dec, ASN1_ERR_BADREAL_);
        buf[i] = (c == ',') ? '.' : c;
    }
    buf[slen] = '\0';
    char *ep = nullptr;
    double d = strtod(buf, &ep);
    if (ep == buf || *ep != '\0') return dec_fail(dec, ASN1_ERR_BADREAL_);
    *val = d;
    return 1;
}

static WINAPI int tt_ASN1BERDecNull(ASN1decoding_t dec, ASN1uint32_t tag)
{
    if (!valid_dec(dec)) return 0;
    bool cons = false;
    if (!expect_tag(dec, tag ? tag : 0x05u, &cons)) return 0;
    if (cons) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) return 0;
    if (inf || len != 0) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    return 1;
}

static int dec_bitstring_impl(ASN1decoding_t dec, ASN1uint32_t tag, ASN1bitstring_t *val, bool zero_copy)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->value = nullptr;

    if (zero_copy) {
        const ASN1octet_t *saved = dec->pos;
        bool cons = false;
        if (!expect_tag(dec, tag ? tag : 0x03u, &cons)) return 0;
        if (!cons) {
            ASN1uint32_t len = 0, inf = 0;
            if (!decode_length_raw(dec, &len, &inf)) return 0;
            if (inf || len == 0) return dec_fail(dec, ASN1_ERR_CORRUPT_);
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || len > rem) return dec_fail(dec, ASN1_ERR_EOD_);
            uint8_t ub = dec->pos[0];
            if (ub > 7u || (len == 1u && ub != 0u)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
            size_t bytes = len - 1u;
            size_t bits = 0;
            if (!tt::checked_mul<size_t>(bytes, 8u, &bits) || bits < ub || bits - ub > UINT32_MAX)
                return dec_fail(dec, ASN1_ERR_LARGE_);
            val->length = (ASN1uint32_t)(bits - ub);
            val->value = bytes ? (dec->pos + 1) : nullptr;
            dec->pos += len;
            return 1;
        }
        dec->pos = (ASN1octet_t *)saved;
    }

    tt::TryBuf bytes;
    uint8_t ub = 0;
    if (!read_bitstring_content(dec, tag, bytes, ub, 0)) return 0;
    size_t bits = 0;
    if (!tt::checked_mul<size_t>(bytes.size(), 8u, &bits) || bits < ub || bits - ub > UINT32_MAX)
        return dec_fail(dec, ASN1_ERR_LARGE_);
    if (bytes.size()) {
        auto *buf = (ASN1octet_t *)dec_alloc_impl(dec, bytes.size());
        if (!buf) return 0;
        memcpy(buf, bytes.data(), bytes.size());
        val->value = buf;
    }
    val->length = (ASN1uint32_t)(bits - ub);
    return 1;
}

static WINAPI int tt_ASN1BERDecBitString(ASN1decoding_t dec, ASN1uint32_t tag, ASN1bitstring_t *val)
{
    return dec_bitstring_impl(dec, tag, val, false);
}

static WINAPI int tt_ASN1BERDecBitString2(ASN1decoding_t dec, ASN1uint32_t tag, ASN1bitstring_t *val)
{
    return dec_bitstring_impl(dec, tag, val, true);
}

static int dec_octetstring_impl(ASN1decoding_t dec, ASN1uint32_t tag, ASN1octetstring_t *val, bool zero_copy)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->value = nullptr;

    if (zero_copy) {
        const ASN1octet_t *saved = dec->pos;
        bool cons = false;
        if (!expect_tag(dec, tag ? tag : 0x04u, &cons)) return 0;
        if (!cons) {
            ASN1uint32_t len = 0, inf = 0;
            if (!decode_length_raw(dec, &len, &inf)) return 0;
            if (inf) return dec_fail(dec, ASN1_ERR_CORRUPT_);
            size_t rem = 0;
            if (!dec_remaining(dec, &rem) || len > rem) return dec_fail(dec, ASN1_ERR_EOD_);
            val->length = len;
            val->value = len ? dec->pos : nullptr;
            dec->pos += len;
            return 1;
        }
        dec->pos = (ASN1octet_t *)saved;
    }

    tt::TryBuf bytes;
    if (!read_string_content(dec, tag, 0x04u, bytes, 0)) return 0;
    if (bytes.size()) {
        auto *buf = (ASN1octet_t *)dec_alloc_impl(dec, bytes.size());
        if (!buf) return 0;
        memcpy(buf, bytes.data(), bytes.size());
        val->value = buf;
    }
    val->length = (ASN1uint32_t)bytes.size();
    return 1;
}

static WINAPI int tt_ASN1BERDecOctetString(ASN1decoding_t dec, ASN1uint32_t tag, ASN1octetstring_t *val)
{
    return dec_octetstring_impl(dec, tag, val, false);
}

static WINAPI int tt_ASN1BERDecOctetString2(ASN1decoding_t dec, ASN1uint32_t tag, ASN1octetstring_t *val)
{
    return dec_octetstring_impl(dec, tag, val, true);
}

static WINAPI int tt_ASN1BERDecCharString(ASN1decoding_t dec, ASN1uint32_t tag, ASN1charstring_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->value = nullptr;
    tt::TryBuf bytes;
    if (!read_string_content(dec, tag, 0x1Bu, bytes, 0)) return 0;
    if (bytes.size()) {
        auto *buf = (ASN1char_t *)dec_alloc_impl(dec, bytes.size());
        if (!buf) return 0;
        memcpy(buf, bytes.data(), bytes.size());
        val->value = buf;
    }
    val->length = (ASN1uint32_t)bytes.size();
    return 1;
}

static WINAPI int tt_ASN1BERDecChar16String(ASN1decoding_t dec, ASN1uint32_t tag, ASN1char16string_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->value = nullptr;
    tt::TryBuf bytes;
    if (!read_string_content(dec, tag, 0x1Eu, bytes, 0)) return 0;
    if (bytes.size() & 1u) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t n = bytes.size() / 2u;
    const uint8_t *bp = (const uint8_t *)bytes.data();
    if (n) {
        auto *buf = (ASN1char16_t *)dec_alloc_impl(dec, bytes.size());
        if (!buf) return 0;
        for (size_t i = 0; i < n; i++)
            buf[i] = (ASN1char16_t)(((uint16_t)bp[2u * i] << 8) | bp[2u * i + 1u]);
        val->value = buf;
    }
    val->length = (ASN1uint32_t)n;
    return 1;
}

static WINAPI int tt_ASN1BERDecChar32String(ASN1decoding_t dec, ASN1uint32_t tag, ASN1char32string_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->value = nullptr;
    tt::TryBuf bytes;
    if (!read_string_content(dec, tag, 0x1Cu, bytes, 0)) return 0;
    if (bytes.size() & 3u) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t n = bytes.size() / 4u;
    const uint8_t *bp = (const uint8_t *)bytes.data();
    if (n) {
        auto *buf = (ASN1char32_t *)dec_alloc_impl(dec, bytes.size());
        if (!buf) return 0;
        for (size_t i = 0; i < n; i++)
            buf[i] = ((uint32_t)bp[4u * i] << 24) | ((uint32_t)bp[4u * i + 1u] << 16) |
                     ((uint32_t)bp[4u * i + 2u] << 8) | (uint32_t)bp[4u * i + 3u];
        val->value = buf;
    }
    val->length = (ASN1uint32_t)n;
    return 1;
}

static WINAPI int tt_ASN1BERDecMultibyteString(ASN1decoding_t dec, ASN1uint32_t tag, ASN1charstring_t *val)
{
    return tt_ASN1BERDecCharString(dec, tag, val);
}

static WINAPI int tt_ASN1BERDecZeroCharString(ASN1decoding_t dec, ASN1uint32_t tag, ASN1ztcharstring_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    *val = nullptr;
    tt::TryBuf bytes;
    if (!read_string_content(dec, tag, 0x1Bu, bytes, 0)) return 0;
    size_t alloc_sz = 0;
    if (!tt::checked_add<size_t>(bytes.size(), 1u, &alloc_sz)) return dec_fail(dec, ASN1_ERR_LARGE_);
    auto *buf = (ASN1char_t *)dec_alloc_impl(dec, alloc_sz);
    if (!buf) return 0;
    if (bytes.size()) memcpy(buf, bytes.data(), bytes.size());
    buf[bytes.size()] = '\0';
    *val = buf;
    return 1;
}

static WINAPI int tt_ASN1BERDecZeroChar16String(ASN1decoding_t dec, ASN1uint32_t tag, ASN1ztchar16string_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    *val = nullptr;
    tt::TryBuf bytes;
    if (!read_string_content(dec, tag, 0x1Eu, bytes, 0)) return 0;
    if (bytes.size() & 1u) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t n = bytes.size() / 2u;
    size_t alloc_sz = 0;
    if (!tt::checked_add<size_t>(bytes.size(), 2u, &alloc_sz)) return dec_fail(dec, ASN1_ERR_LARGE_);
    auto *buf = (ASN1char16_t *)dec_alloc_impl(dec, alloc_sz);
    if (!buf) return 0;
    const uint8_t *bp = (const uint8_t *)bytes.data();
    for (size_t i = 0; i < n; i++)
        buf[i] = (ASN1char16_t)(((uint16_t)bp[2u * i] << 8) | bp[2u * i + 1u]);
    buf[n] = 0;
    *val = buf;
    return 1;
}

static WINAPI int tt_ASN1BERDecZeroChar32String(ASN1decoding_t dec, ASN1uint32_t tag, ASN1ztchar32string_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    *val = nullptr;
    tt::TryBuf bytes;
    if (!read_string_content(dec, tag, 0x1Cu, bytes, 0)) return 0;
    if (bytes.size() & 3u) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t n = bytes.size() / 4u;
    size_t alloc_sz = 0;
    if (!tt::checked_add<size_t>(bytes.size(), 4u, &alloc_sz)) return dec_fail(dec, ASN1_ERR_LARGE_);
    auto *buf = (ASN1char32_t *)dec_alloc_impl(dec, alloc_sz);
    if (!buf) return 0;
    const uint8_t *bp = (const uint8_t *)bytes.data();
    for (size_t i = 0; i < n; i++)
        buf[i] = ((uint32_t)bp[4u * i] << 24) | ((uint32_t)bp[4u * i + 1u] << 16) |
                 ((uint32_t)bp[4u * i + 2u] << 8) | (uint32_t)bp[4u * i + 3u];
    buf[n] = 0;
    *val = buf;
    return 1;
}

static WINAPI int tt_ASN1BERDecZeroMultibyteString(ASN1decoding_t dec, ASN1uint32_t tag, ASN1ztcharstring_t *val)
{
    return tt_ASN1BERDecZeroCharString(dec, tag, val);
}

static WINAPI int tt_ASN1BERDecUTF8String(ASN1decoding_t dec, ASN1uint32_t tag, ASN1wstring_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->value = nullptr;
    tt::TryBuf u8;
    if (!read_string_content(dec, tag, 0x0Cu, u8, 0)) return 0;
    std::u16string u16;
    if (!tt_utf8_to_u16_strict((const uint8_t *)u8.data(), u8.size(), u16)) return dec_fail(dec, ASN1_ERR_UTF8_);
    size_t wbytes = 0;
    if (!tt::checked_mul<size_t>(u16.size() + 1u, sizeof(WCHAR), &wbytes))
        return dec_fail(dec, ASN1_ERR_LARGE_);
    auto *buf = (WCHAR *)dec_alloc_impl(dec, wbytes);
    if (!buf) return 0;
    if (!u16.empty()) memcpy(buf, u16.data(), u16.size() * sizeof(WCHAR));
    buf[u16.size()] = 0;
    val->length = (ASN1uint32_t)u16.size();
    val->value = buf;
    return 1;
}

static WINAPI int tt_ASN1BERDecObjectIdentifier(ASN1decoding_t dec, ASN1uint32_t tag, ASN1objectidentifier_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    *val = nullptr;
    bool cons = false;
    if (!expect_tag(dec, tag ? tag : 0x06u, &cons)) return 0;
    if (cons) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) return 0;
    if (inf || len == 0) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || len > rem) return dec_fail(dec, ASN1_ERR_EOD_);
    std::vector<uint32_t> arcs;
    if (!decode_oid_bytes(dec->pos, len, arcs)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    dec->pos += len;

    /* Allocate all nodes as a contiguous array or linked nodes */
    ASN1objectidentifier_t head = nullptr;
    ASN1objectidentifier_t tail = nullptr;
    for (uint32_t arc : arcs) {
        auto *node = (ASN1objectidentifier_s *)dec_alloc_impl(dec, sizeof(ASN1objectidentifier_s));
        if (!node) {
            while (head) { ASN1objectidentifier_t nx = head->next; tracked_free(head); head = nx; }
            return 0;
        }
        node->value = arc;
        node->next = nullptr;
        if (!head) head = tail = node;
        else { tail->next = node; tail = node; }
    }
    *val = head;
    return 1;
}

static WINAPI int tt_ASN1BERDecObjectIdentifier2(ASN1decoding_t dec, ASN1uint32_t tag, ASN1objectidentifier2_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    memset(val, 0, sizeof *val);
    bool cons = false;
    if (!expect_tag(dec, tag ? tag : 0x06u, &cons)) return 0;
    if (cons) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) return 0;
    if (inf || len == 0) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || len > rem) return dec_fail(dec, ASN1_ERR_EOD_);
    std::vector<uint32_t> arcs;
    if (!decode_oid_bytes(dec->pos, len, arcs)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    if (arcs.size() > 16) return dec_fail(dec, ASN1_ERR_LARGE_);
    dec->pos += len;
    val->count = (ASN1uint16_t)arcs.size();
    for (size_t i = 0; i < arcs.size(); i++) val->value[i] = arcs[i];
    return 1;
}

static WINAPI int tt_ASN1BERDecEoid(ASN1decoding_t dec, ASN1uint32_t tag, ASN1encodedOID_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->value = nullptr;
    bool cons = false;
    if (!expect_tag(dec, tag ? tag : 0x06u, &cons)) return 0;
    if (cons) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    ASN1uint32_t len = 0, inf = 0;
    if (!decode_length_raw(dec, &len, &inf)) return 0;
    if (inf || len == 0 || len > UINT16_MAX) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || len > rem) return dec_fail(dec, ASN1_ERR_EOD_);
    std::vector<uint32_t> arcs;
    if (!decode_oid_bytes(dec->pos, len, arcs)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    auto *buf = (ASN1octet_t *)dec_alloc_impl(dec, len);
    if (!buf) return 0;
    memcpy(buf, dec->pos, len);
    dec->pos += len;
    val->length = (ASN1uint16_t)len;
    val->value = buf;
    return 1;
}

static WINAPI int tt_ASN1BERDecGeneralizedTime(ASN1decoding_t dec, ASN1uint32_t tag, ASN1generalizedtime_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    memset(val, 0, sizeof *val);
    tt::TryBuf sbuf;
    if (!read_string_content(dec, tag, 0x18u, sbuf, 0)) return 0;
    if (sbuf.size() < 10 || sbuf.size() > 64) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    const uint8_t *s = (const uint8_t *)sbuf.data();
    size_t slen = sbuf.size();

    uint32_t yr = 0, mo = 0, dy = 0, hr = 0, mn = 0, sc = 0;
    if (!parse_digits(s, 4, &yr) || !parse_digits(s + 4, 2, &mo) ||
        !parse_digits(s + 6, 2, &dy) || !parse_digits(s + 8, 2, &hr))
        return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t pos = 10;
    if (pos + 2 <= slen && s[pos] >= '0' && s[pos] <= '9') {
        if (!parse_digits(s + pos, 2, &mn)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
        pos += 2;
        if (pos + 2 <= slen && s[pos] >= '0' && s[pos] <= '9') {
            if (!parse_digits(s + pos, 2, &sc)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
            pos += 2;
        }
    }
    uint32_t ms = 0;
    if (pos < slen && (s[pos] == '.' || s[pos] == ',')) {
        pos++;
        size_t fstart = pos;
        uint32_t scale = 100;
        while (pos < slen && s[pos] >= '0' && s[pos] <= '9') {
            if (scale > 0) {
                ms += (uint32_t)(s[pos] - '0') * scale;
                scale /= 10;
            }
            pos++;
        }
        if (pos == fstart) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    }
    uint8_t univ = 0;
    int16_t diff = 0;
    if (pos < slen) {
        if (s[pos] == 'Z') {
            univ = 1;
            pos++;
        } else if (s[pos] == '+' || s[pos] == '-') {
            bool neg = (s[pos] == '-');
            pos++;
            uint32_t th = 0, tm = 0;
            if (pos + 2 > slen || !parse_digits(s + pos, 2, &th))
                return dec_fail(dec, ASN1_ERR_CORRUPT_);
            pos += 2;
            if (pos + 2 <= slen && s[pos] >= '0' && s[pos] <= '9') {
                if (!parse_digits(s + pos, 2, &tm)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
                pos += 2;
            }
            if (th > 23 || tm > 59) return dec_fail(dec, ASN1_ERR_CORRUPT_);
            diff = (int16_t)((int)(th * 60u + tm) * (neg ? -1 : 1));
        } else {
            return dec_fail(dec, ASN1_ERR_CORRUPT_);
        }
    }
    if (pos != slen) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    if (mo < 1 || mo > 12 || dy < 1 || dy > 31 || hr > 23 || mn > 59 || sc > 59)
        return dec_fail(dec, ASN1_ERR_CORRUPT_);

    val->year = (ASN1uint16_t)yr;
    val->month = (ASN1uint8_t)mo;
    val->day = (ASN1uint8_t)dy;
    val->hour = (ASN1uint8_t)hr;
    val->minute = (ASN1uint8_t)mn;
    val->second = (ASN1uint8_t)sc;
    val->millisecond = (ASN1uint16_t)ms;
    val->universal = univ;
    val->diff = diff;
    return 1;
}

static WINAPI int tt_ASN1BERDecUTCTime(ASN1decoding_t dec, ASN1uint32_t tag, ASN1utctime_t *val)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    memset(val, 0, sizeof *val);
    tt::TryBuf sbuf;
    if (!read_string_content(dec, tag, 0x17u, sbuf, 0)) return 0;
    if (sbuf.size() < 11 || sbuf.size() > 32) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    const uint8_t *s = (const uint8_t *)sbuf.data();
    size_t slen = sbuf.size();

    uint32_t yr = 0, mo = 0, dy = 0, hr = 0, mn = 0, sc = 0;
    if (!parse_digits(s, 2, &yr) || !parse_digits(s + 2, 2, &mo) ||
        !parse_digits(s + 4, 2, &dy) || !parse_digits(s + 6, 2, &hr) ||
        !parse_digits(s + 8, 2, &mn))
        return dec_fail(dec, ASN1_ERR_CORRUPT_);
    size_t pos = 10;
    if (pos + 2 <= slen && s[pos] >= '0' && s[pos] <= '9') {
        if (!parse_digits(s + pos, 2, &sc)) return dec_fail(dec, ASN1_ERR_CORRUPT_);
        pos += 2;
    }
    if (pos >= slen) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    uint8_t univ = 0;
    int16_t diff = 0;
    if (s[pos] == 'Z') {
        univ = 1;
        pos++;
    } else if (s[pos] == '+' || s[pos] == '-') {
        bool neg = (s[pos] == '-');
        pos++;
        uint32_t th = 0, tm = 0;
        if (pos + 4 != slen || !parse_digits(s + pos, 2, &th) || !parse_digits(s + pos + 2, 2, &tm))
            return dec_fail(dec, ASN1_ERR_CORRUPT_);
        if (th > 23 || tm > 59) return dec_fail(dec, ASN1_ERR_CORRUPT_);
        diff = (int16_t)((int)(th * 60u + tm) * (neg ? -1 : 1));
        pos += 4;
    } else {
        return dec_fail(dec, ASN1_ERR_CORRUPT_);
    }
    if (pos != slen) return dec_fail(dec, ASN1_ERR_CORRUPT_);
    if (mo < 1 || mo > 12 || dy < 1 || dy > 31 || hr > 23 || mn > 59 || sc > 59)
        return dec_fail(dec, ASN1_ERR_CORRUPT_);

    val->year = (ASN1uint8_t)yr;
    val->month = (ASN1uint8_t)mo;
    val->day = (ASN1uint8_t)dy;
    val->hour = (ASN1uint8_t)hr;
    val->minute = (ASN1uint8_t)mn;
    val->second = (ASN1uint8_t)sc;
    val->universal = univ;
    val->diff = diff;
    return 1;
}

static int dec_opentype_impl(ASN1decoding_t dec, ASN1open_t *val, bool zero_copy)
{
    if (!valid_dec(dec) || !val || !tt_mem_writable(val, sizeof *val))
        return dec_fail(dec, ASN1_ERR_BADARGS_);
    val->length = 0;
    val->encoded = nullptr;
    ASN1octet_t *start = dec->pos;
    if (!skip_tlv(dec, 0)) { dec->pos = start; return 0; }
    size_t len = (size_t)(dec->pos - start);
    if (len > UINT32_MAX) { dec->pos = start; return dec_fail(dec, ASN1_ERR_LARGE_); }
    if (zero_copy) {
        val->length = (ASN1uint32_t)len;
        val->encoded = len ? start : nullptr;
        return 1;
    }
    if (len) {
        auto *buf = (ASN1octet_t *)dec_alloc_impl(dec, len);
        if (!buf) { dec->pos = start; return 0; }
        memcpy(buf, start, len);
        val->encoded = buf;
    }
    val->length = (ASN1uint32_t)len;
    return 1;
}

static WINAPI int tt_ASN1BERDecOpenType(ASN1decoding_t dec, ASN1open_t *val)
{
    return dec_opentype_impl(dec, val, false);
}

static WINAPI int tt_ASN1BERDecOpenType2(ASN1decoding_t dec, ASN1open_t *val)
{
    return dec_opentype_impl(dec, val, true);
}

/* ============================================================================
 * Comparison, Intx, and Free helpers
 * ============================================================================ */

static WINAPI int tt_ASN1bitstring_cmp(ASN1bitstring_t *v1, ASN1bitstring_t *v2, int fIgnoreZeroTrailingBits)
{
    if (v1 == v2) return 0;
    ASN1bitstring_t s1{}, s2{};
    if (!v1 || !v2 || !tt_peek_copy(&s1, v1, sizeof s1) || !tt_peek_copy(&s2, v2, sizeof s2))
        return v1 ? 1 : -1;
    uint32_t len1 = s1.length, len2 = s2.length;
    size_t b1 = (size_t)(((uint64_t)len1 + 7ull) / 8ull), b2 = (size_t)(((uint64_t)len2 + 7ull) / 8ull);
    if ((b1 && (!s1.value || !tt_mem_readable(s1.value, b1))) ||
        (b2 && (!s2.value || !tt_mem_readable(s2.value, b2))))
        return -1;
    if (fIgnoreZeroTrailingBits) {
        while (len1 > 0 && !(s1.value[(len1 - 1u) >> 3] & (0x80u >> ((len1 - 1u) & 7u)))) len1--;
        while (len2 > 0 && !(s2.value[(len2 - 1u) >> 3] & (0x80u >> ((len2 - 1u) & 7u)))) len2--;
    }
    uint32_t minlen = len1 < len2 ? len1 : len2;
    for (uint32_t i = 0; i < minlen; i++) {
        int bit1 = (s1.value[i >> 3] & (0x80u >> (i & 7u))) ? 1 : 0;
        int bit2 = (s2.value[i >> 3] & (0x80u >> (i & 7u))) ? 1 : 0;
        if (bit1 != bit2) return bit1 - bit2;
    }
    return (len1 < len2) ? -1 : (len1 > len2 ? 1 : 0);
}

static WINAPI int tt_ASN1octetstring_cmp(ASN1octetstring_t *v1, ASN1octetstring_t *v2)
{
    if (v1 == v2) return 0;
    ASN1octetstring_t s1{}, s2{};
    if (!v1 || !v2 || !tt_peek_copy(&s1, v1, sizeof s1) || !tt_peek_copy(&s2, v2, sizeof s2))
        return v1 ? 1 : -1;
    if ((s1.length && (!s1.value || !tt_mem_readable(s1.value, s1.length))) ||
        (s2.length && (!s2.value || !tt_mem_readable(s2.value, s2.length))))
        return -1;
    uint32_t minlen = s1.length < s2.length ? s1.length : s2.length;
    if (minlen) {
        int r = memcmp(s1.value, s2.value, minlen);
        if (r != 0) return r;
    }
    return (s1.length < s2.length) ? -1 : (s1.length > s2.length ? 1 : 0);
}

static WINAPI int tt_ASN1objectidentifier_cmp(ASN1objectidentifier_t *v1, ASN1objectidentifier_t *v2)
{
    if (v1 == v2) return 0;
    if (!v1 || !v2 || !tt_mem_readable(v1, sizeof *v1) || !tt_mem_readable(v2, sizeof *v2))
        return v1 ? 1 : -1;
    ASN1objectidentifier_t a = *v1, b = *v2;
    for (size_t i = 0; i < MAX_OID_ARCS && a && b; i++) {
        if (!tt_mem_readable(a, sizeof *a) || !tt_mem_readable(b, sizeof *b)) return -1;
        if (a->value != b->value) return (a->value < b->value) ? -1 : 1;
        a = a->next;
        b = b->next;
    }
    if (a == b) return 0;
    return a ? 1 : -1;
}

static WINAPI int tt_ASN1objectidentifier2_cmp(ASN1objectidentifier2_t *v1, ASN1objectidentifier2_t *v2)
{
    if (v1 == v2) return 0;
    ASN1objectidentifier2_t s1{}, s2{};
    if (!v1 || !v2 || !tt_peek_copy(&s1, v1, sizeof s1) || !tt_peek_copy(&s2, v2, sizeof s2))
        return v1 ? 1 : -1;
    uint16_t c1 = s1.count <= 16 ? s1.count : 16;
    uint16_t c2 = s2.count <= 16 ? s2.count : 16;
    uint16_t m = c1 < c2 ? c1 : c2;
    for (uint16_t i = 0; i < m; i++) {
        if (s1.value[i] != s2.value[i]) return (s1.value[i] < s2.value[i]) ? -1 : 1;
    }
    return (c1 < c2) ? -1 : (c1 > c2 ? 1 : 0);
}

static WINAPI int tt_ASN1charstring_cmp(ASN1charstring_t *v1, ASN1charstring_t *v2)
{
    return tt_ASN1octetstring_cmp((ASN1octetstring_t *)v1, (ASN1octetstring_t *)v2);
}

static WINAPI int tt_ASN1char16string_cmp(ASN1char16string_t *v1, ASN1char16string_t *v2)
{
    if (v1 == v2) return 0;
    ASN1char16string_t s1{}, s2{};
    if (!v1 || !v2 || !tt_peek_copy(&s1, v1, sizeof s1) || !tt_peek_copy(&s2, v2, sizeof s2))
        return v1 ? 1 : -1;
    size_t b1 = 0, b2 = 0;
    if (!tt::checked_mul<size_t>(s1.length, 2u, &b1) || !tt::checked_mul<size_t>(s2.length, 2u, &b2))
        return -1;
    if ((b1 && (!s1.value || !tt_mem_readable(s1.value, b1))) ||
        (b2 && (!s2.value || !tt_mem_readable(s2.value, b2))))
        return -1;
    uint32_t m = s1.length < s2.length ? s1.length : s2.length;
    for (uint32_t i = 0; i < m; i++) {
        if (s1.value[i] != s2.value[i]) return (s1.value[i] < s2.value[i]) ? -1 : 1;
    }
    return (s1.length < s2.length) ? -1 : (s1.length > s2.length ? 1 : 0);
}

static WINAPI int tt_ASN1char32string_cmp(ASN1char32string_t *v1, ASN1char32string_t *v2)
{
    if (v1 == v2) return 0;
    ASN1char32string_t s1{}, s2{};
    if (!v1 || !v2 || !tt_peek_copy(&s1, v1, sizeof s1) || !tt_peek_copy(&s2, v2, sizeof s2))
        return v1 ? 1 : -1;
    size_t b1 = 0, b2 = 0;
    if (!tt::checked_mul<size_t>(s1.length, 4u, &b1) || !tt::checked_mul<size_t>(s2.length, 4u, &b2))
        return -1;
    if ((b1 && (!s1.value || !tt_mem_readable(s1.value, b1))) ||
        (b2 && (!s2.value || !tt_mem_readable(s2.value, b2))))
        return -1;
    uint32_t m = s1.length < s2.length ? s1.length : s2.length;
    for (uint32_t i = 0; i < m; i++) {
        if (s1.value[i] != s2.value[i]) return (s1.value[i] < s2.value[i]) ? -1 : 1;
    }
    return (s1.length < s2.length) ? -1 : (s1.length > s2.length ? 1 : 0);
}

static WINAPI int tt_ASN1ztcharstring_cmp(ASN1ztcharstring_t v1, ASN1ztcharstring_t v2)
{
    if (v1 == v2) return 0;
    if (!v1 || !v2) return v1 ? 1 : -1;
    size_t l1 = 0, l2 = 0;
    if (!tt_peek_len(v1, &l1) || !tt_peek_len(v2, &l2))
        return -1;
    size_t m = l1 < l2 ? l1 : l2;
    if (m) {
        int r = memcmp(v1, v2, m);
        if (r != 0) return r;
    }
    return (l1 < l2) ? -1 : (l1 > l2 ? 1 : 0);
}

static WINAPI int tt_ASN1ztchar16string_cmp(ASN1ztchar16string_t v1, ASN1ztchar16string_t v2)
{
    if (v1 == v2) return 0;
    if (!v1 || !v2) return v1 ? 1 : -1;
    size_t l1 = 0, l2 = 0;
    if (!tt_peek_len((const WCHAR *)v1, &l1) || !tt_peek_len((const WCHAR *)v2, &l2))
        return -1;
    size_t m = l1 < l2 ? l1 : l2;
    for (size_t i = 0; i < m; i++) {
        if (v1[i] != v2[i]) return (v1[i] < v2[i]) ? -1 : 1;
    }
    return (l1 < l2) ? -1 : (l1 > l2 ? 1 : 0);
}

static bool safe_str32len(const ASN1char32_t *p, size_t *out_len)
{
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last_page = 0;
    bool have_page = false;
    size_t n = 0;
    for (;;) {
        if (a > UINTPTR_MAX - 3u) return false;
        uintptr_t p0 = a & ~(uintptr_t)4095u;
        uintptr_t p1 = (a + 3u) & ~(uintptr_t)4095u;
        if (!have_page || p0 != last_page) {
            if (!tt_mem_readable((const void *)a, 1)) return false;
            last_page = p0;
            have_page = true;
        }
        if (p1 != p0) {
            if (!tt_mem_readable((const void *)(a + 3u), 1)) return false;
            last_page = p1;
        }
        if (*(const ASN1char32_t *)a == 0) {
            if (out_len) *out_len = n;
            return true;
        }
        a += 4u;
        n++;
    }
}

static WINAPI int tt_ASN1ztchar32string_cmp(ASN1ztchar32string_t v1, ASN1ztchar32string_t v2)
{
    if (v1 == v2) return 0;
    if (!v1 || !v2) return v1 ? 1 : -1;
    size_t l1 = 0, l2 = 0;
    if (!safe_str32len(v1, &l1) || !safe_str32len(v2, &l2))
        return -1;
    size_t m = l1 < l2 ? l1 : l2;
    for (size_t i = 0; i < m; i++) {
        if (v1[i] != v2[i]) return (v1[i] < v2[i]) ? -1 : 1;
    }
    return (l1 < l2) ? -1 : (l1 > l2 ? 1 : 0);
}

static WINAPI int tt_ASN1open_cmp(ASN1open_t *v1, ASN1open_t *v2)
{
    return tt_ASN1octetstring_cmp((ASN1octetstring_t *)v1, (ASN1octetstring_t *)v2);
}

static WINAPI int tt_ASN1generalizedtime_cmp(ASN1generalizedtime_t *v1, ASN1generalizedtime_t *v2)
{
    if (v1 == v2) return 0;
    if (!v1 || !v2 || !tt_mem_readable(v1, sizeof *v1) || !tt_mem_readable(v2, sizeof *v2))
        return v1 ? 1 : -1;
    int64_t t1 = time_to_utc_ms(v1->year, v1->month, v1->day, v1->hour, v1->minute, v1->second,
                                v1->millisecond, v1->universal != 0, v1->diff);
    int64_t t2 = time_to_utc_ms(v2->year, v2->month, v2->day, v2->hour, v2->minute, v2->second,
                                v2->millisecond, v2->universal != 0, v2->diff);
    return (t1 < t2) ? -1 : (t1 > t2 ? 1 : 0);
}

static WINAPI int tt_ASN1utctime_cmp(ASN1utctime_t *v1, ASN1utctime_t *v2)
{
    if (v1 == v2) return 0;
    if (!v1 || !v2 || !tt_mem_readable(v1, sizeof *v1) || !tt_mem_readable(v2, sizeof *v2))
        return v1 ? 1 : -1;
    int y1 = (v1->year >= 50) ? (1900 + v1->year) : (2000 + v1->year);
    int y2 = (v2->year >= 50) ? (1900 + v2->year) : (2000 + v2->year);
    int64_t t1 = time_to_utc_ms(y1, v1->month, v1->day, v1->hour, v1->minute, v1->second,
                                0, v1->universal != 0, v1->diff);
    int64_t t2 = time_to_utc_ms(y2, v2->month, v2->day, v2->hour, v2->minute, v2->second,
                                0, v2->universal != 0, v2->diff);
    return (t1 < t2) ? -1 : (t1 > t2 ? 1 : 0);
}

static WINAPI int tt_ASN1intx_cmp(ASN1intx_t *v1, ASN1intx_t *v2)
{
    if (v1 == v2) return 0;
    tt::TryBuf a, b;
    if (!intx_read(v1, a) || !intx_read(v2, b)) return v1 ? 1 : -1;
    return intx_cmp_vec(a, b);
}

static WINAPI void tt_ASN1intx_setuint32(ASN1intx_t *dst, ASN1uint32_t val)
{
    if (!dst || !tt_mem_writable(dst, sizeof *dst)) return;
    uint8_t bytes[5] = {
        0x00u,
        (uint8_t)(val >> 24),
        (uint8_t)(val >> 16),
        (uint8_t)(val >> 8),
        (uint8_t)(val)
    };
    size_t i = 0;
    while (i < 4 && bytes[i] == 0x00u && !(bytes[i + 1] & 0x80u)) i++;
    intx_store_bytes(dst, bytes + i, 5u - i);
}

static WINAPI ASN1uint32_t tt_ASN1intx_uoctets(ASN1intx_t *val)
{
    tt::TryBuf v;
    if (!intx_read(val, v)) return 0;
    const uint8_t *p = (const uint8_t *)v.data();
    size_t i = 0;
    while (i + 1 < v.size() && p[i] == 0x00u) i++;
    return (ASN1uint32_t)(v.size() - i);
}

static WINAPI void tt_ASN1intx_free(ASN1intx_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1intx_add(ASN1intx_t *dst, ASN1intx_t *v1, ASN1intx_t *v2)
{
    tt::TryBuf a, b, res;
    if (!dst || !intx_read(v1, a) || !intx_read(v2, b)) return;
    if (intx_add_vec(a, b, false, res)) intx_store(dst, res);
}

static WINAPI void tt_ASN1intx_sub(ASN1intx_t *dst, ASN1intx_t *v1, ASN1intx_t *v2)
{
    tt::TryBuf a, b, res;
    if (!dst || !intx_read(v1, a) || !intx_read(v2, b)) return;
    if (intx_add_vec(a, b, true, res)) intx_store(dst, res);
}

static WINAPI int tt_ASN1intx_dup(ASN1intx_t *dst, ASN1intx_t *src)
{
    tt::TryBuf v;
    if (!dst || !intx_read(src, v)) return 0;
    return intx_store(dst, v) ? 1 : 0;
}

static WINAPI uint64_t tt_ASN1intx2uint64(ASN1intx_t *val)
{
    tt::TryBuf v;
    if (!intx_read(val, v)) return 0;
    uint64_t out = 0;
    if (!decode_unsigned_range((const ASN1octet_t *)v.data(), (ASN1uint32_t)v.size(), UINT64_MAX, &out)) return 0;
    return out;
}

static WINAPI ASN1int32_t tt_ASN1intx2int32(ASN1intx_t *val)
{
    tt::TryBuf v;
    if (!intx_read(val, v)) return 0;
    int64_t out = 0;
    if (!decode_signed_range((const ASN1octet_t *)v.data(), (ASN1uint32_t)v.size(), INT32_MIN, INT32_MAX, &out)) return 0;
    return (ASN1int32_t)out;
}

static WINAPI ASN1uint32_t tt_ASN1intx2uint32(ASN1intx_t *val)
{
    tt::TryBuf v;
    if (!intx_read(val, v)) return 0;
    uint64_t out = 0;
    if (!decode_unsigned_range((const ASN1octet_t *)v.data(), (ASN1uint32_t)v.size(), UINT32_MAX, &out)) return 0;
    return (ASN1uint32_t)out;
}

static WINAPI int tt_ASN1intxisuint32(ASN1intx_t *val)
{
    tt::TryBuf v;
    if (!intx_read(val, v)) return 0;
    uint64_t out = 0;
    return decode_unsigned_range((const ASN1octet_t *)v.data(), (ASN1uint32_t)v.size(), UINT32_MAX, &out) ? 1 : 0;
}

static WINAPI ASN1uint32_t tt_ASN1uint32_uoctets(ASN1uint32_t val)
{
    if (val <= 0xFFu) return 1;
    if (val <= 0xFFFFu) return 2;
    if (val <= 0xFFFFFFu) return 3;
    return 4;
}

static WINAPI ASN1uint32_t tt_ASN1int32_octets(ASN1int32_t val)
{
    if (val >= -128 && val <= 127) return 1;
    if (val >= -32768 && val <= 32767) return 2;
    if (val >= -8388608 && val <= 8388607) return 3;
    return 4;
}

static WINAPI void tt_ASN1utf8string_free(ASN1wstring_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1bitstring_free(ASN1bitstring_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1octetstring_free(ASN1octetstring_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1objectidentifier_free(ASN1objectidentifier_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    ASN1objectidentifier_t cur = *val;
    *val = nullptr;
    for (size_t i = 0; i < MAX_OID_ARCS && cur; i++) {
        if (!tt_mem_readable(cur, sizeof *cur)) break;
        ASN1objectidentifier_t nx = cur->next;
        tracked_free(cur);
        cur = nx;
    }
}

static WINAPI void tt_ASN1charstring_free(ASN1charstring_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1char16string_free(ASN1char16string_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1char32string_free(ASN1char32string_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->value);
    val->value = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1ztcharstring_free(ASN1ztcharstring_t val)
{
    tracked_free(val);
}

static WINAPI void tt_ASN1ztchar16string_free(ASN1ztchar16string_t val)
{
    tracked_free(val);
}

static WINAPI void tt_ASN1ztchar32string_free(ASN1ztchar32string_t val)
{
    tracked_free(val);
}

static WINAPI void tt_ASN1open_free(ASN1open_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->encoded);
    val->encoded = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1stringtable_free(ASN1stringtable_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tracked_free(val->values);
    val->values = nullptr;
    val->length = 0;
}

static WINAPI void tt_ASN1real_free(ASN1real_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    tt_ASN1intx_free(&val->mantissa);
    tt_ASN1intx_free(&val->exponent);
}

static WINAPI void tt_ASN1external_free(ASN1external_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    if (val->identification.o == 1) tt_ASN1objectidentifier_free(&val->identification.u.syntax);
    else if (val->identification.o == 3) tt_ASN1objectidentifier_free(&val->identification.u.context_negotiation.transfer_syntax);
    if (val->data_value_descriptor) { tracked_free(val->data_value_descriptor); val->data_value_descriptor = nullptr; }
    if (val->data_value.o == 0) tt_ASN1open_free(&val->data_value.u.notation);
    else if (val->data_value.o == 1) tt_ASN1bitstring_free(&val->data_value.u.encoded);
}

static WINAPI void tt_ASN1embeddedpdv_free(ASN1embeddedpdv_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    switch (val->identification.o) {
    case 0:
        tt_ASN1objectidentifier_free(&val->identification.u.syntaxes.abstract);
        tt_ASN1objectidentifier_free(&val->identification.u.syntaxes.transfer);
        break;
    case 1: tt_ASN1objectidentifier_free(&val->identification.u.syntax); break;
    case 3: tt_ASN1objectidentifier_free(&val->identification.u.context_negotiation.transfer_syntax); break;
    case 4: tt_ASN1objectidentifier_free(&val->identification.u.transfer_syntax); break;
    default: break;
    }
    if (val->data_value.o == 0) tt_ASN1open_free(&val->data_value.u.notation);
    else if (val->data_value.o == 1) tt_ASN1bitstring_free(&val->data_value.u.encoded);
}

static WINAPI void tt_ASN1characterstring_free(ASN1characterstring_t *val)
{
    if (!val || !tt_mem_writable(val, sizeof *val)) return;
    switch (val->identification.o) {
    case 0:
        tt_ASN1objectidentifier_free(&val->identification.u.syntaxes.abstract);
        tt_ASN1objectidentifier_free(&val->identification.u.syntaxes.transfer);
        break;
    case 1: tt_ASN1objectidentifier_free(&val->identification.u.syntax); break;
    case 3: tt_ASN1objectidentifier_free(&val->identification.u.context_negotiation.transfer_syntax); break;
    case 4: tt_ASN1objectidentifier_free(&val->identification.u.transfer_syntax); break;
    default: break;
    }
    if (val->data_value.o == 0) tt_ASN1open_free(&val->data_value.u.notation);
    else if (val->data_value.o == 1) tt_ASN1octetstring_free(&val->data_value.u.encoded);
}

/* ================================================================== PER (ITU-T X.691) Codec (127 exports) */

namespace {

inline bool per_is_aligned(ASN1encodingrule_e rule) { return (rule & ASN1_PER_RULE_UNALIGNED_) == 0; }

bool per_bits_to_bytes(uint64_t nbits, size_t *out_bytes)
{
    uint64_t bytes = (nbits >> 3) + ((nbits & 7ULL) ? 1ULL : 0ULL);
    if (bytes > SIZE_MAX) return false;
    *out_bytes = (size_t)bytes;
    return true;
}

bool per_dec_has_bits(ASN1decoding_t dec, uint64_t nbits)
{
    if (!valid_dec(dec)) return false;
    if (dec->bit >= 8u) { dec->err = ASN1_ERR_CORRUPT_; return false; }
    size_t rem = 0;
    if (!dec_remaining(dec, &rem)) { dec->err = ASN1_ERR_CORRUPT_; return false; }
    uint64_t avail = rem ? ((uint64_t)rem * 8ULL - (uint64_t)dec->bit) : 0ULL;
    if (nbits > avail) { dec->err = ASN1_ERR_EOD_; return false; }
    return true;
}

void per_dec_free_on_err(ASN1decoding_t dec, void *p)
{
    if (!p) return;
    if (valid_dec(dec) && ((DecoderImpl *)dec)->decoded_buf) return;
    tracked_free(p);
}

bool per_enc_put_bit(ASN1encoding_t enc, ASN1uint32_t bit)
{
    if (!valid_enc(enc)) return false;
    if (enc->bit >= 8u) { enc->err = ASN1_ERR_CORRUPT_; return false; }
    if (enc->bit == 0) {
        if (!enc_ensure(enc, 1)) return false;
        *enc->pos = (ASN1octet_t)((bit & 1u) << 7);
        enc->bit = 1;
        enc->len = (ASN1uint32_t)((enc->pos - enc->buf) + 1u);
        return true;
    }
    if (!enc->buf || !enc->pos || enc->pos < enc->buf || (size_t)(enc->pos - enc->buf) >= enc->size) {
        enc->err = ASN1_ERR_CORRUPT_;
        return false;
    }
    if (bit & 1u) *enc->pos |= (ASN1octet_t)(1u << (7u - enc->bit));
    enc->bit++;
    if (enc->bit >= 8u) {
        enc->bit = 0;
        enc->pos++;
        enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
    } else {
        enc->len = (ASN1uint32_t)((enc->pos - enc->buf) + 1u);
    }
    return true;
}

bool per_enc_put_bits(ASN1encoding_t enc, ASN1uint32_t nbits, ASN1uint32_t val)
{
    if (!valid_enc(enc)) return false;
    if (nbits > 32u) { enc->err = ASN1_ERR_BADARGS_; return false; }
    for (ASN1uint32_t i = nbits; i > 0; i--) {
        if (!per_enc_put_bit(enc, (val >> (i - 1u)) & 1u)) return false;
    }
    return true;
}

bool per_enc_align_impl(ASN1encoding_t enc)
{
    if (!valid_enc(enc)) return false;
    if (enc->bit >= 8u) { enc->err = ASN1_ERR_CORRUPT_; return false; }
    if (enc->bit != 0) {
        if (!enc->buf || !enc->pos || enc->pos < enc->buf || (size_t)(enc->pos - enc->buf) >= enc->size) {
            enc->err = ASN1_ERR_CORRUPT_;
            return false;
        }
        enc->bit = 0;
        enc->pos++;
        enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
    }
    return true;
}

bool per_enc_put_octets(ASN1encoding_t enc, const ASN1octet_t *src, ASN1uint32_t nbytes)
{
    if (!valid_enc(enc)) return false;
    if (enc->bit >= 8u) { enc->err = ASN1_ERR_CORRUPT_; return false; }
    if (!nbytes) return true;
    if (!src || !tt_mem_readable(src, nbytes)) { enc->err = ASN1_ERR_BADARGS_; return false; }
    if (enc->bit == 0) return enc_put_bytes(enc, src, nbytes);
    for (ASN1uint32_t i = 0; i < nbytes; i++) {
        if (!per_enc_put_bits(enc, 8u, src[i])) return false;
    }
    return true;
}

bool per_enc_length(ASN1encoding_t enc, ASN1uint32_t len)
{
    if (per_is_aligned(enc->eRule) && !per_enc_align_impl(enc)) return false;
    if (len < 128u) return per_enc_put_bits(enc, 8u, len);
    if (len < 16384u) return per_enc_put_bits(enc, 16u, 0x8000u | len);
    if (!per_enc_put_bits(enc, 8u, 0xC1u)) return false;
    return per_enc_put_bits(enc, 32u, len);
}

bool per_dec_get_bit(ASN1decoding_t dec, ASN1uint32_t *out)
{
    if (!valid_dec(dec) || !out) return false;
    if (dec->bit >= 8u) { dec->err = ASN1_ERR_CORRUPT_; return false; }
    size_t rem = 0;
    if (!dec_remaining(dec, &rem) || rem == 0) { dec->err = ASN1_ERR_EOD_; return false; }
    *out = (ASN1uint32_t)((*dec->pos >> (7u - dec->bit)) & 1u);
    dec->bit++;
    if (dec->bit >= 8u) {
        dec->bit = 0;
        dec->pos++;
    }
    dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
    return true;
}

bool per_dec_get_bits(ASN1decoding_t dec, ASN1uint32_t nbits, ASN1uint32_t *out)
{
    if (!valid_dec(dec) || !out) return false;
    if (nbits > 32u) { dec->err = ASN1_ERR_BADARGS_; return false; }
    ASN1uint32_t v = 0;
    for (ASN1uint32_t i = 0; i < nbits; i++) {
        ASN1uint32_t b = 0;
        if (!per_dec_get_bit(dec, &b)) return false;
        v = (v << 1) | b;
    }
    *out = v;
    return true;
}

bool per_dec_align_impl(ASN1decoding_t dec)
{
    if (!valid_dec(dec)) return false;
    if (dec->bit >= 8u) { dec->err = ASN1_ERR_CORRUPT_; return false; }
    if (dec->bit != 0) {
        size_t rem = 0;
        if (!dec_remaining(dec, &rem) || rem == 0) { dec->err = ASN1_ERR_EOD_; return false; }
        dec->bit = 0;
        dec->pos++;
        dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
    }
    return true;
}

bool per_dec_get_octets(ASN1decoding_t dec, ASN1octet_t *dst, ASN1uint32_t nbytes)
{
    if (!valid_dec(dec)) return false;
    if (!nbytes) return true;
    if (!dst) { dec->err = ASN1_ERR_BADARGS_; return false; }
    if (dec->bit == 0) {
        size_t rem = 0;
        if (!dec_remaining(dec, &rem) || rem < nbytes) { dec->err = ASN1_ERR_EOD_; return false; }
        memcpy(dst, dec->pos, nbytes);
        dec->pos += nbytes;
        dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
        return true;
    }
    for (ASN1uint32_t i = 0; i < nbytes; i++) {
        ASN1uint32_t v = 0;
        if (!per_dec_get_bits(dec, 8u, &v)) return false;
        dst[i] = (ASN1octet_t)v;
    }
    return true;
}

bool per_dec_length(ASN1decoding_t dec, ASN1uint32_t *out)
{
    if (!valid_dec(dec) || !out) return false;
    if (per_is_aligned(dec->eRule) && !per_dec_align_impl(dec)) return false;
    ASN1uint32_t b0 = 0;
    if (!per_dec_get_bits(dec, 8u, &b0)) return false;
    if ((b0 & 0x80u) == 0) { *out = b0; return true; }
    if ((b0 & 0xC0u) == 0x80u) {
        ASN1uint32_t b1 = 0;
        if (!per_dec_get_bits(dec, 8u, &b1)) return false;
        *out = ((b0 & 0x3Fu) << 8) | b1;
        return true;
    }
    ASN1uint32_t ext = 0;
    if (!per_dec_get_bits(dec, 32u, &ext)) return false;
    *out = ext;
    return true;
}

} /* anonymous namespace */

/* ---- PER Encoder Exports ---- */
static WINAPI int tt_ASN1PEREncAlignment(ASN1encoding_t enc)
{
    return per_enc_align_impl(enc) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncFlush(ASN1encoding_t enc)
{
    return per_enc_align_impl(enc) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncBit(ASN1encoding_t enc, ASN1uint32_t bit)
{
    return per_enc_put_bit(enc, bit) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncBitVal(ASN1encoding_t enc, ASN1uint32_t nbits, ASN1uint32_t val)
{
    return per_enc_put_bits(enc, nbits, val) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncBits(ASN1encoding_t enc, ASN1uint32_t nbits, const ASN1octet_t *buf)
{
    if (!valid_enc(enc)) return 0;
    if (!nbits) return 1;
    size_t nbytes = 0;
    if (!per_bits_to_bytes(nbits, &nbytes)) { enc->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!buf || !tt_mem_readable(buf, nbytes)) { enc->err = ASN1_ERR_BADARGS_; return 0; }
    for (ASN1uint32_t i = 0; i < nbits; i++) {
        ASN1uint32_t b = (buf[i / 8u] >> (7u - (i & 7u))) & 1u;
        if (!per_enc_put_bit(enc, b)) return 0;
    }
    return 1;
}
static WINAPI int tt_ASN1PEREncBitIntx(ASN1encoding_t enc, ASN1uint32_t nbits, const ASN1intx_t *val)
{
    if (!valid_enc(enc)) return 0;
    if (!val || !tt_mem_readable(val, sizeof(ASN1intx_t))) { enc->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1intx_t snap;
    memcpy(&snap, val, sizeof snap);
    ASN1uint32_t v = 0;
    if (snap.length) {
        if (!snap.value || !tt_mem_readable(snap.value, snap.length)) {
            enc->err = ASN1_ERR_BADARGS_; return 0;
        }
        for (ASN1uint32_t i = 0; i < snap.length && i < 4u; i++) v = (v << 8) | snap.value[i];
    }
    return per_enc_put_bits(enc, nbits <= 32u ? nbits : 32u, v) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncBoolean(ASN1encoding_t enc, ASN1bool_t val)
{
    return per_enc_put_bit(enc, val ? 1u : 0u) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncZero(ASN1encoding_t enc, ASN1uint32_t nbits)
{
    if (!valid_enc(enc)) return 0;
    size_t nbytes_req = 0;
    if (!per_bits_to_bytes(nbits, &nbytes_req)) { enc->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!nbits) return 1;
    if (enc->bit >= 8u) { enc->err = ASN1_ERR_CORRUPT_; return 0; }
    ASN1uint32_t rem = nbits;
    if (enc->bit != 0) {
        ASN1uint32_t lead = 8u - enc->bit;
        if (lead > rem) lead = rem;
        for (ASN1uint32_t i = 0; i < lead; i++) if (!per_enc_put_bit(enc, 0u)) return 0;
        rem -= lead;
    }
    ASN1uint32_t whole = rem / 8u;
    if (whole) {
        if (!enc_ensure(enc, whole)) return 0;
        memset(enc->pos, 0, whole);
        enc->pos += whole;
        enc->len = (ASN1uint32_t)(enc->pos - enc->buf);
        rem -= whole * 8u;
    }
    for (ASN1uint32_t i = 0; i < rem; i++) if (!per_enc_put_bit(enc, 0u)) return 0;
    return 1;
}
static WINAPI int tt_ASN1PEREncOctets(ASN1encoding_t enc, const ASN1octet_t *buf, ASN1uint32_t nbytes)
{
    if (!enc) return 0;
    return per_enc_put_octets(enc, buf, nbytes) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncRemoveZeroBits(ASN1uint32_t *nbits, const ASN1octet_t *val, ASN1uint32_t minbits)
{
    if (!nbits || !tt_mem_writable(nbits, sizeof(ASN1uint32_t))) return 0;
    ASN1uint32_t n = *nbits;
    if (val && n > minbits) {
        size_t bytes = 0;
        if (!per_bits_to_bytes(n, &bytes)) return 0;
        if (!tt_mem_readable(val, bytes)) return 0;
        while (n > minbits) {
            ASN1uint32_t idx = n - 1u;
            if ((val[idx / 8u] >> (7u - (idx & 7u))) & 1u) break;
            n--;
        }
    }
    *nbits = n;
    return 1;
}
static WINAPI int tt_ASN1PEREncExtensionBitClear(ASN1encoding_t enc) { return per_enc_put_bit(enc, 0u) ? 1 : 0; }
static WINAPI int tt_ASN1PEREncExtensionBitSet(ASN1encoding_t enc) { return per_enc_put_bit(enc, 1u) ? 1 : 0; }
static WINAPI int tt_ASN1PEREncCheckExtensions(ASN1uint32_t nbits, const ASN1octet_t *val)
{
    if (!val || !nbits) return 0;
    size_t bytes = 0;
    if (!per_bits_to_bytes(nbits, &bytes)) return 0;
    if (!tt_mem_readable(val, bytes)) return 0;
    for (ASN1uint32_t i = 0; i < nbits; i++) {
        if ((val[i / 8u] >> (7u - (i & 7u))) & 1u) return 1;
    }
    return 0;
}
static WINAPI int tt_ASN1PEREncNormallySmall(ASN1encoding_t enc, ASN1uint32_t val)
{
    if (!valid_enc(enc)) return 0;
    if (val < 64u) return per_enc_put_bits(enc, 7u, val) ? 1 : 0;
    if (!per_enc_put_bit(enc, 1u)) return 0;
    return per_enc_length(enc, val) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncNormallySmallBits(ASN1encoding_t enc, ASN1uint32_t nbits, const ASN1octet_t *val)
{
    if (!tt_ASN1PEREncNormallySmall(enc, nbits)) return 0;
    return tt_ASN1PEREncBits(enc, nbits, val);
}
static WINAPI int tt_ASN1PEREncInteger(ASN1encoding_t enc, ASN1int32_t val)
{
    if (!valid_enc(enc)) return 0;
    uint8_t b[4] = { (uint8_t)(val >> 24), (uint8_t)(val >> 16), (uint8_t)(val >> 8), (uint8_t)val };
    if (!per_enc_length(enc, 4u)) return 0;
    return per_enc_put_octets(enc, b, 4u) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncUnsignedInteger(ASN1encoding_t enc, ASN1uint32_t val)
{
    if (!valid_enc(enc)) return 0;
    uint8_t b[4] = { (uint8_t)(val >> 24), (uint8_t)(val >> 16), (uint8_t)(val >> 8), (uint8_t)val };
    if (!per_enc_length(enc, 4u)) return 0;
    return per_enc_put_octets(enc, b, 4u) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncUnsignedShort(ASN1encoding_t enc, ASN1uint16_t val)
{
    if (!valid_enc(enc)) return 0;
    uint8_t b[2] = { (uint8_t)(val >> 8), (uint8_t)val };
    if (!per_enc_length(enc, 2u)) return 0;
    return per_enc_put_octets(enc, b, 2u) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncDouble(ASN1encoding_t enc, double val)
{
    if (!valid_enc(enc)) return 0;
    uint8_t b[8]; memcpy(b, &val, 8);
    if (!per_enc_length(enc, 8u)) return 0;
    return per_enc_put_octets(enc, b, 8u) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncFragmentedLength(ASN1encoding_t enc, ASN1uint32_t *out_len, ASN1uint32_t total_len)
{
    if (!valid_enc(enc)) return 0;
    if (out_len && tt_mem_writable(out_len, sizeof(ASN1uint32_t))) *out_len = total_len;
    return per_enc_length(enc, total_len) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncFragmented(ASN1encoding_t enc, ASN1uint32_t nbits, const ASN1octet_t *val, ASN1uint32_t unit_bits)
{
    (void)unit_bits;
    if (!per_enc_length(enc, nbits)) return 0;
    return tt_ASN1PEREncBits(enc, nbits, val);
}
static WINAPI int tt_ASN1PEREncFragmentedIntx(ASN1encoding_t enc, const ASN1intx_t *val)
{
    ASN1intx_t s{};
    if (!valid_enc(enc) || !val || !tt_peek_copy(&s, val, sizeof s)) return 0;
    if (!per_enc_length(enc, s.length)) return 0;
    return per_enc_put_octets(enc, s.value, s.length) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncFragmentedUIntx(ASN1encoding_t enc, const ASN1intx_t *val)
{
    return tt_ASN1PEREncFragmentedIntx(enc, val);
}
static WINAPI int tt_ASN1PEREncFlushFragmentedToParent(ASN1encoding_t enc)
{
    if (!valid_enc(enc)) return 0;
    if (!per_enc_align_impl(enc)) return 0;
    auto *impl = (EncoderImpl *)enc;
    if (impl->parent && impl->parent != enc && valid_enc(impl->parent) && enc->len) {
        if (!per_enc_put_octets(impl->parent, enc->buf, enc->len)) return 0;
    }
    enc->pos = enc->buf;
    enc->len = 0;
    enc->bit = 0;
    return 1;
}
static WINAPI int tt_ASN1PEREncCharString(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char_t *val, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_enc(enc)) return 0;
    if (!per_enc_length(enc, len)) return 0;
    return per_enc_put_octets(enc, (const ASN1octet_t *)val, len) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncChar16String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char16_t *val, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_enc(enc)) return 0;
    ASN1uint32_t nbytes = 0;
    if (!tt::checked_mul<ASN1uint32_t>(len, 2u, &nbytes)) { enc->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!per_enc_length(enc, len)) return 0;
    return per_enc_put_octets(enc, (const ASN1octet_t *)val, nbytes) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncChar32String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char32_t *val, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_enc(enc)) return 0;
    ASN1uint32_t nbytes = 0;
    if (!tt::checked_mul<ASN1uint32_t>(len, 4u, &nbytes)) { enc->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!per_enc_length(enc, len)) return 0;
    return per_enc_put_octets(enc, (const ASN1octet_t *)val, nbytes) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncTableCharString(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char_t *val, ASN1uint32_t nbits, const ASN1stringtable_t *tbl)
{
    (void)tbl;
    return tt_ASN1PEREncCharString(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncTableChar16String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char16_t *val, ASN1uint32_t nbits, const ASN1stringtable_t *tbl)
{
    (void)tbl;
    return tt_ASN1PEREncChar16String(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncTableChar32String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char32_t *val, ASN1uint32_t nbits, const ASN1stringtable_t *tbl)
{
    (void)tbl;
    return tt_ASN1PEREncChar32String(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncFragmentedCharString(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char_t *val, ASN1uint32_t nbits)
{
    return tt_ASN1PEREncCharString(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncFragmentedChar16String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char16_t *val, ASN1uint32_t nbits)
{
    return tt_ASN1PEREncChar16String(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncFragmentedChar32String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char32_t *val, ASN1uint32_t nbits)
{
    return tt_ASN1PEREncChar32String(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncFragmentedTableCharString(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char_t *val, ASN1uint32_t nbits, const ASN1stringtable_t *tbl)
{
    (void)tbl;
    return tt_ASN1PEREncCharString(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncFragmentedTableChar16String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char16_t *val, ASN1uint32_t nbits, const ASN1stringtable_t *tbl)
{
    (void)tbl;
    return tt_ASN1PEREncChar16String(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncFragmentedTableChar32String(ASN1encoding_t enc, ASN1uint32_t len, const ASN1char32_t *val, ASN1uint32_t nbits, const ASN1stringtable_t *tbl)
{
    (void)tbl;
    return tt_ASN1PEREncChar32String(enc, len, val, nbits);
}
static WINAPI int tt_ASN1PEREncMultibyteString(ASN1encoding_t enc, const ASN1charstring_t *val)
{
    ASN1charstring_t s{};
    if (!valid_enc(enc) || !val || !tt_peek_copy(&s, val, sizeof s)) return 0;
    return tt_ASN1PEREncCharString(enc, s.length, s.value, 8u);
}
static WINAPI int tt_ASN1PEREncObjectIdentifier(ASN1encoding_t enc, const ASN1objectidentifier_t *val)
{
    if (!valid_enc(enc)) return 0;
    if (!val || !tt_mem_readable(val, sizeof(ASN1objectidentifier_t))) { enc->err = ASN1_ERR_BADARGS_; return 0; }
    std::vector<ASN1uint32_t> arcs;
    ASN1objectidentifier_t cur = *val;
    while (cur) {
        if (arcs.size() >= MAX_OID_ARCS) { enc->err = ASN1_ERR_OVERFLOW_; return 0; }
        if (!tt_mem_readable(cur, sizeof(ASN1objectidentifier_s))) { enc->err = ASN1_ERR_BADARGS_; return 0; }
        arcs.push_back(cur->value);
        cur = cur->next;
    }
    if (!per_enc_length(enc, (ASN1uint32_t)arcs.size())) return 0;
    for (ASN1uint32_t a : arcs) if (!per_enc_put_bits(enc, 32u, a)) return 0;
    return 1;
}
static WINAPI int tt_ASN1PEREncObjectIdentifier2(ASN1encoding_t enc, const ASN1objectidentifier2_t *val)
{
    ASN1objectidentifier2_t s{};
    if (!valid_enc(enc) || !val || !tt_peek_copy(&s, val, sizeof s)) return 0;
    ASN1uint32_t n = s.count <= 16u ? s.count : 16u;
    if (!per_enc_length(enc, n)) return 0;
    for (ASN1uint32_t i = 0; i < n; i++) if (!per_enc_put_bits(enc, 32u, s.value[i])) return 0;
    return 1;
}
static WINAPI int tt_ASN1PEREncGeneralizedTime(ASN1encoding_t enc, const ASN1generalizedtime_t *val, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_enc(enc) || !val || !tt_mem_readable(val, sizeof(ASN1generalizedtime_t))) return 0;
    if (!per_enc_length(enc, (ASN1uint32_t)sizeof(ASN1generalizedtime_t))) return 0;
    return per_enc_put_octets(enc, (const ASN1octet_t *)val, (ASN1uint32_t)sizeof(ASN1generalizedtime_t)) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncUTCTime(ASN1encoding_t enc, const ASN1utctime_t *val, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_enc(enc) || !val || !tt_mem_readable(val, sizeof(ASN1utctime_t))) return 0;
    if (!per_enc_length(enc, (ASN1uint32_t)sizeof(ASN1utctime_t))) return 0;
    return per_enc_put_octets(enc, (const ASN1octet_t *)val, (ASN1uint32_t)sizeof(ASN1utctime_t)) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncOctetString_FixedSize(ASN1encoding_t enc, const ASN1octet_t *val, ASN1uint32_t len)
{
    return per_enc_put_octets(enc, val, len) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncOctetString_FixedSizeEx(ASN1encoding_t enc, const ASN1octet_t *val, ASN1uint32_t len, ASN1uint32_t ext)
{
    (void)ext;
    return per_enc_put_octets(enc, val, len) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncOctetString_NoSize(ASN1encoding_t enc, const ASN1octetstring_t *val)
{
    ASN1octetstring_t s{};
    if (!valid_enc(enc) || !val || !tt_peek_copy(&s, val, sizeof s)) return 0;
    if (!per_enc_length(enc, s.length)) return 0;
    return per_enc_put_octets(enc, s.value, s.length) ? 1 : 0;
}
static WINAPI int tt_ASN1PEREncOctetString_VarSize(ASN1encoding_t enc, const ASN1octetstring_t *val, ASN1uint32_t lb, ASN1uint32_t ub)
{
    (void)lb; (void)ub;
    return tt_ASN1PEREncOctetString_NoSize(enc, val);
}
static WINAPI int tt_ASN1PEREncOctetString_VarSizeEx(ASN1encoding_t enc, const ASN1octetstring_t *val, ASN1uint32_t lb, ASN1uint32_t ub)
{
    (void)lb; (void)ub;
    return tt_ASN1PEREncOctetString_NoSize(enc, val);
}
static WINAPI int tt_ASN1PEREncSimpleChoice(ASN1encoding_t enc, ASN1uint32_t choice, ASN1uint32_t count, const ASN1PerEncFun_t *fns, void *data)
{
    if (!valid_enc(enc) || !count || choice >= count) { if (valid_enc(enc)) enc->err = ASN1_ERR_CHOICE_; return 0; }
    ASN1PerEncFun_t fn = nullptr;
    if (fns) {
        if (!tt_mem_readable(fns + choice, sizeof(ASN1PerEncFun_t))) { enc->err = ASN1_ERR_BADARGS_; return 0; }
        fn = fns[choice];
        if (fn && !tt_code_callable((const void *)fn)) { enc->err = ASN1_ERR_BADARGS_; return 0; }
    }
    if (!per_enc_length(enc, choice)) return 0;
    if (fn) {
        tt::AppCall ac;
        return fn(enc, data);
    }
    return 1;
}
static WINAPI int tt_ASN1PEREncSimpleChoiceEx(ASN1encoding_t enc, ASN1uint32_t choice, ASN1uint32_t root_cnt, ASN1uint32_t ext_cnt, const ASN1PerEncFun_t *fns, void *data)
{
    ASN1uint32_t total = 0;
    if (!tt::checked_add<ASN1uint32_t>(root_cnt, ext_cnt, &total)) {
        if (valid_enc(enc)) enc->err = ASN1_ERR_OVERFLOW_;
        return 0;
    }
    return tt_ASN1PEREncSimpleChoice(enc, choice, total, fns, data);
}
static WINAPI int tt_ASN1PEREncComplexChoice(ASN1encoding_t enc, ASN1uint32_t choice, ASN1uint32_t root_cnt, ASN1uint32_t ext_cnt, const ASN1PerEncFun_t *fns, void *data)
{
    return tt_ASN1PEREncSimpleChoiceEx(enc, choice, root_cnt, ext_cnt, fns, data);
}
[[gnu::noinline]] static int per_enc_seq_of_nosize_impl(ASN1encoding_t enc, ASN1uint32_t count, void *items, ASN1uint32_t item_size, ASN1PerEncFun_t fn)
{
    if (!valid_enc_nonnull(enc)) return 0;
    if (count > 0 && (!items || !fn || !tt_code_callable((const void *)fn))) { enc->err = ASN1_ERR_BADARGS_; return 0; }
    size_t total = 0;
    if (count > 0 && !tt::checked_mul<size_t>(count, item_size ? item_size : 1u, &total)) {
        enc->err = ASN1_ERR_OVERFLOW_; return 0;
    }
    if (!per_enc_length(enc, count)) return 0;
    for (ASN1uint32_t i = 0; i < count; i++) {
        int r;
        {
            tt::AppCall ac;
            r = fn(enc, (uint8_t *)items + (size_t)i * item_size);
        }
        if (!r) return 0;
    }
    return 1;
}
[[gnu::noinline]] static WINAPI int tt_ASN1PEREncSeqOf_NoSize(ASN1encoding_t enc, ASN1uint32_t count, void *items, ASN1uint32_t item_size, ASN1PerEncFun_t fn)
{
    if (!enc) return 0;
    return per_enc_seq_of_nosize_impl(enc, count, items, item_size, fn);
}
static WINAPI int tt_ASN1PEREncSeqOf_VarSize(ASN1encoding_t enc, ASN1uint32_t count, void *items, ASN1uint32_t item_size, ASN1PerEncFun_t fn, ASN1uint32_t lb, ASN1uint32_t ub)
{
    (void)lb; (void)ub;
    return tt_ASN1PEREncSeqOf_NoSize(enc, count, items, item_size, fn);
}

/* ---- PER Decoder Exports ---- */
static WINAPI int tt_ASN1PERDecAlignment(ASN1decoding_t dec) { return per_dec_align_impl(dec) ? 1 : 0; }
static WINAPI int tt_ASN1PERDecFlush(ASN1decoding_t dec) { return per_dec_align_impl(dec) ? 1 : 0; }
static WINAPI int tt_ASN1PERDecBit(ASN1decoding_t dec, ASN1uint32_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1uint32_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    return per_dec_get_bit(dec, out) ? 1 : 0;
}
static bool per_dec_bits_u64(ASN1decoding_t dec, uint64_t nbits, ASN1octet_t *out)
{
    if (!nbits) return true;
    size_t nbytes = 0;
    if (!per_bits_to_bytes(nbits, &nbytes)) { dec->err = ASN1_ERR_OVERFLOW_; return false; }
    if (!out || !tt_mem_writable(out, nbytes)) { dec->err = ASN1_ERR_BADARGS_; return false; }
    if (!per_dec_has_bits(dec, nbits)) return false;
    if (dec->bit == 0) {
        size_t full = (size_t)(nbits >> 3);
        if (full) {
            memcpy(out, dec->pos, full);
            dec->pos += full;
        }
        uint32_t rem = (uint32_t)(nbits & 7ULL);
        if (rem) {
            out[full] = (ASN1octet_t)(*dec->pos & (uint8_t)(0xFFu << (8u - rem)));
            dec->bit = rem;
        }
        dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
        return true;
    }
    memset(out, 0, nbytes);
    size_t full = (size_t)(nbits >> 3);
    uint32_t shift = dec->bit;
    for (size_t b = 0; b < full; b++) {
        uint8_t hi = dec->pos[0];
        uint8_t lo = dec->pos[1];
        out[b] = (ASN1octet_t)((hi << shift) | (lo >> (8u - shift)));
        dec->pos++;
    }
    uint32_t rem = (uint32_t)(nbits & 7ULL);
    for (uint32_t r = 0; r < rem; r++) {
        ASN1uint32_t bit = 0;
        if (!per_dec_get_bit(dec, &bit)) return false;
        if (bit) out[full] |= (ASN1octet_t)(1u << (7u - r));
    }
    dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
    return true;
}
static WINAPI int tt_ASN1PERDecBits(ASN1decoding_t dec, ASN1uint32_t nbits, ASN1octet_t *out)
{
    if (!valid_dec(dec)) return 0;
    return per_dec_bits_u64(dec, (uint64_t)nbits, out) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecBoolean(ASN1decoding_t dec, ASN1bool_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1bool_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t b = 0;
    if (!per_dec_get_bit(dec, &b)) return 0;
    *out = (ASN1bool_t)(b ? 1 : 0);
    return 1;
}
static WINAPI int tt_ASN1PERDecSkipBits(ASN1decoding_t dec, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!per_dec_has_bits(dec, nbits)) return 0;
    uint64_t total_bits = (uint64_t)dec->bit + (uint64_t)nbits;
    dec->pos += (size_t)(total_bits >> 3);
    dec->bit = (ASN1uint32_t)(total_bits & 7ULL);
    dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
    return 1;
}
static WINAPI int tt_ASN1PERDecSkipNormallySmall(ASN1decoding_t dec)
{
    if (!valid_dec(dec)) return 0;
    ASN1uint32_t flag = 0;
    if (!per_dec_get_bit(dec, &flag)) return 0;
    if (!flag) return tt_ASN1PERDecSkipBits(dec, 6u);
    ASN1uint32_t len = 0;
    return per_dec_length(dec, &len) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecSkipFragmented(ASN1decoding_t dec, ASN1uint32_t unit_bits)
{
    if (!valid_dec(dec)) return 0;
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len)) return 0;
    uint64_t nbits = (uint64_t)len * (uint64_t)(unit_bits ? unit_bits : 8u);
    if (!per_dec_has_bits(dec, nbits)) return 0;
    uint64_t total_bits = (uint64_t)dec->bit + nbits;
    dec->pos += (size_t)(total_bits >> 3);
    dec->bit = (ASN1uint32_t)(total_bits & 7ULL);
    dec->len = (ASN1uint32_t)(dec->pos - dec->buf);
    return 1;
}
static WINAPI int tt_ASN1PERDecSkipNormallySmallExtension(ASN1decoding_t dec) { return tt_ASN1PERDecSkipNormallySmall(dec); }
static WINAPI int tt_ASN1PERDecSkipNormallySmallExtensionFragmented(ASN1decoding_t dec) { return tt_ASN1PERDecSkipNormallySmall(dec); }
static WINAPI int tt_ASN1PERDecExtension(ASN1decoding_t dec, ASN1uint32_t nbits, ASN1octet_t *out) { return tt_ASN1PERDecBits(dec, nbits, out); }
static WINAPI int tt_ASN1PERDecFragmentedExtension(ASN1decoding_t dec, ASN1uint32_t *nbits, ASN1octet_t **out)
{
    if (!valid_dec(dec)) return 0;
    if (!nbits || !out || !tt_mem_writable(nbits, sizeof(ASN1uint32_t)) || !tt_mem_writable(out, sizeof(void *))) {
        dec->err = ASN1_ERR_BADARGS_; return 0;
    }
    ASN1uint32_t n = 0;
    if (!per_dec_length(dec, &n)) return 0;
    size_t bytes = 0;
    if (!per_bits_to_bytes(n, &bytes)) { dec->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!per_dec_has_bits(dec, n)) return 0;
    ASN1octet_t *buf = bytes ? (ASN1octet_t *)dec_alloc_impl(dec, bytes) : nullptr;
    if (bytes && !buf) return 0;
    if (n && !tt_ASN1PERDecBits(dec, n, buf)) { per_dec_free_on_err(dec, buf); return 0; }
    *nbits = n; *out = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecNormallySmallExtension(ASN1decoding_t dec, ASN1uint32_t *nbits, ASN1octet_t **out)
{
    return tt_ASN1PERDecFragmentedExtension(dec, nbits, out);
}
static WINAPI int tt_ASN1PERDecN8Val(ASN1decoding_t dec, ASN1uint8_t *out, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, 1)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t v = 0;
    if (!per_dec_get_bits(dec, nbits <= 8u ? nbits : 8u, &v)) return 0;
    *out = (ASN1uint8_t)v;
    return 1;
}
static WINAPI int tt_ASN1PERDecN16Val(ASN1decoding_t dec, ASN1uint16_t *out, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, 2)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t v = 0;
    if (!per_dec_get_bits(dec, nbits <= 16u ? nbits : 16u, &v)) return 0;
    *out = (ASN1uint16_t)v;
    return 1;
}
static WINAPI int tt_ASN1PERDecN32Val(ASN1decoding_t dec, ASN1uint32_t *out, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, 4)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    return per_dec_get_bits(dec, nbits <= 32u ? nbits : 32u, out) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecU8Val(ASN1decoding_t dec, ASN1uint8_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecN8Val(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecU16Val(ASN1decoding_t dec, ASN1uint16_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecN16Val(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecU32Val(ASN1decoding_t dec, ASN1uint32_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecN32Val(dec, out, nbits); }
static inline ASN1int32_t per_sign_extend(ASN1uint32_t v, ASN1uint32_t nbits)
{
    if (nbits == 0 || nbits >= 32u) return (ASN1int32_t)v;
    ASN1uint32_t sign = 1u << (nbits - 1u);
    if (v & sign) v |= ~(sign - 1u);
    return (ASN1int32_t)v;
}
static WINAPI int tt_ASN1PERDecS8Val(ASN1decoding_t dec, ASN1int8_t *out, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, 1)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t bits = nbits <= 8u ? nbits : 8u;
    ASN1uint32_t v = 0;
    if (!per_dec_get_bits(dec, bits, &v)) return 0;
    *out = (ASN1int8_t)per_sign_extend(v, bits);
    return 1;
}
static WINAPI int tt_ASN1PERDecS16Val(ASN1decoding_t dec, ASN1int16_t *out, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, 2)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t bits = nbits <= 16u ? nbits : 16u;
    ASN1uint32_t v = 0;
    if (!per_dec_get_bits(dec, bits, &v)) return 0;
    *out = (ASN1int16_t)per_sign_extend(v, bits);
    return 1;
}
static WINAPI int tt_ASN1PERDecS32Val(ASN1decoding_t dec, ASN1int32_t *out, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, 4)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t bits = nbits <= 32u ? nbits : 32u;
    ASN1uint32_t v = 0;
    if (!per_dec_get_bits(dec, bits, &v)) return 0;
    *out = per_sign_extend(v, bits);
    return 1;
}
static int per_dec_intx_val(ASN1decoding_t dec, ASN1intx_t *out, ASN1uint32_t nbits, bool is_signed)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1intx_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    if (nbits == 0) {
        ASN1octet_t *buf = (ASN1octet_t *)dec_alloc_impl(dec, 1u);
        if (!buf) return 0;
        buf[0] = 0;
        out->length = 1u;
        out->value = buf;
        return 1;
    }
    size_t bytes = 0;
    if (!per_bits_to_bytes(nbits, &bytes)) { dec->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!per_dec_has_bits(dec, (uint64_t)nbits)) return 0;
    ASN1uint32_t rem = nbits & 7u;
    ASN1uint32_t full = nbits >> 3u;
    ASN1uint32_t top = 0;
    if (!per_dec_get_bits(dec, rem ? rem : 8u, &top)) return 0;
    if (rem) {
        if (is_signed && (top & (1u << (rem - 1u))))
            top |= (~((1u << rem) - 1u)) & 0xFFu;
        ASN1octet_t *buf = (ASN1octet_t *)dec_alloc_impl(dec, bytes);
        if (!buf) return 0;
        buf[0] = (ASN1octet_t)top;
        if (full && !per_dec_get_octets(dec, buf + 1, full)) { per_dec_free_on_err(dec, buf); return 0; }
        out->length = (ASN1uint32_t)bytes;
        out->value = buf;
        return 1;
    }
    /* Byte-aligned width: unsigned values with MSB set need a leading 0x00 octet in signed two's-complement ASN1intx_t. */
    bool need_pad = !is_signed && ((top & 0x80u) != 0);
    size_t total = bytes + (need_pad ? 1u : 0u);
    if (total < bytes || total > (size_t)UINT32_MAX) { dec->err = ASN1_ERR_OVERFLOW_; return 0; }
    ASN1octet_t *buf = (ASN1octet_t *)dec_alloc_impl(dec, total);
    if (!buf) return 0;
    size_t pos = 0;
    if (need_pad) buf[pos++] = 0;
    buf[pos++] = (ASN1octet_t)top;
    if (full > 1u && !per_dec_get_octets(dec, buf + pos, full - 1u)) { per_dec_free_on_err(dec, buf); return 0; }
    out->length = (ASN1uint32_t)total;
    out->value = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecSXVal(ASN1decoding_t dec, ASN1intx_t *out, ASN1uint32_t nbits)
{
    return per_dec_intx_val(dec, out, nbits, true);
}
static WINAPI int tt_ASN1PERDecUXVal(ASN1decoding_t dec, ASN1intx_t *out, ASN1uint32_t nbits)
{
    return per_dec_intx_val(dec, out, nbits, false);
}
static WINAPI int tt_ASN1PERDecInteger(ASN1decoding_t dec, ASN1int32_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1int32_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len) || len == 0 || len > 4u) { dec->err = ASN1_ERR_CORRUPT_; return 0; }
    uint8_t b[4] = {};
    if (!per_dec_get_octets(dec, b, len)) return 0;
    int32_t v = (b[0] & 0x80u) ? -1 : 0;
    for (ASN1uint32_t i = 0; i < len; i++) v = (int32_t)(((uint32_t)v << 8) | b[i]);
    *out = v;
    return 1;
}
static WINAPI int tt_ASN1PERDecUnsignedInteger(ASN1decoding_t dec, ASN1uint32_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1uint32_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len) || len == 0 || len > 4u) { dec->err = ASN1_ERR_CORRUPT_; return 0; }
    uint8_t b[4] = {};
    if (!per_dec_get_octets(dec, b, len)) return 0;
    uint32_t v = 0;
    for (ASN1uint32_t i = 0; i < len; i++) v = (v << 8) | b[i];
    *out = v;
    return 1;
}
static WINAPI int tt_ASN1PERDecUnsignedShort(ASN1decoding_t dec, ASN1uint16_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1uint16_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t v = 0;
    if (!tt_ASN1PERDecUnsignedInteger(dec, &v)) return 0;
    *out = (ASN1uint16_t)v;
    return 1;
}
static WINAPI int tt_ASN1PERDecDouble(ASN1decoding_t dec, double *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(double))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len) || len != 8u) { dec->err = ASN1_ERR_BADREAL_; return 0; }
    uint8_t b[8];
    if (!per_dec_get_octets(dec, b, 8u)) return 0;
    memcpy(out, b, 8);
    return 1;
}
static WINAPI int tt_ASN1PERDecFragmentedLength(ASN1decoding_t dec, ASN1uint32_t *out_len)
{
    if (!valid_dec(dec)) return 0;
    if (!out_len || !tt_mem_writable(out_len, sizeof(ASN1uint32_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    return per_dec_length(dec, out_len) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecFragmented(ASN1decoding_t dec, ASN1uint32_t *out_len, void **out_buf, ASN1uint32_t unit_bits)
{
    if (!valid_dec(dec)) return 0;
    if (!out_len || !out_buf || !tt_mem_writable(out_len, sizeof(ASN1uint32_t)) || !tt_mem_writable(out_buf, sizeof(void *))) {
        dec->err = ASN1_ERR_BADARGS_; return 0;
    }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len)) return 0;
    uint64_t nbits = (uint64_t)len * (uint64_t)(unit_bits ? unit_bits : 8u);
    size_t nbytes = 0;
    if (!per_bits_to_bytes(nbits, &nbytes)) { dec->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!per_dec_has_bits(dec, nbits)) return 0;
    ASN1octet_t *buf = nbytes ? (ASN1octet_t *)dec_alloc_impl(dec, nbytes) : nullptr;
    if (nbytes && !buf) return 0;
    if (nbits && !per_dec_bits_u64(dec, nbits, buf)) { per_dec_free_on_err(dec, buf); return 0; }
    *out_len = len; *out_buf = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecFragmentedIntx(ASN1decoding_t dec, ASN1intx_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1intx_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len)) return 0;
    if (!per_dec_has_bits(dec, (uint64_t)len * 8ULL)) return 0;
    ASN1octet_t *buf = len ? (ASN1octet_t *)dec_alloc_impl(dec, len) : nullptr;
    if (len && !buf) return 0;
    if (len && !per_dec_get_octets(dec, buf, len)) { per_dec_free_on_err(dec, buf); return 0; }
    out->length = len; out->value = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecFragmentedUIntx(ASN1decoding_t dec, ASN1intx_t *out) { return tt_ASN1PERDecFragmentedIntx(dec, out); }
static WINAPI int tt_ASN1PERDecCharString(ASN1decoding_t dec, ASN1charstring_t *out, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1charstring_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len)) return 0;
    size_t alloc_sz = 0;
    if (!tt::checked_add<size_t>(len, 1u, &alloc_sz)) { dec->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!per_dec_has_bits(dec, (uint64_t)len * 8ULL)) return 0;
    ASN1char_t *buf = (ASN1char_t *)dec_alloc_impl(dec, alloc_sz);
    if (!buf) return 0;
    if (len && !per_dec_get_octets(dec, (ASN1octet_t *)buf, len)) { per_dec_free_on_err(dec, buf); return 0; }
    buf[len] = 0;
    out->length = len; out->value = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecCharStringNoAlloc(ASN1decoding_t dec, ASN1uint32_t len, ASN1char_t *out, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_dec(dec)) return 0;
    if (len && (!out || !tt_mem_writable(out, len))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    return per_dec_get_octets(dec, (ASN1octet_t *)out, len) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecChar16String(ASN1decoding_t dec, ASN1char16string_t *out, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1char16string_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len)) return 0;
    ASN1uint32_t byte_len = 0;
    size_t len1 = 0, alloc_sz = 0;
    if (!tt::checked_mul<ASN1uint32_t>(len, 2u, &byte_len) ||
        !tt::checked_add<size_t>(len, 1u, &len1) ||
        !tt::checked_mul<size_t>(len1, 2u, &alloc_sz)) {
        dec->err = ASN1_ERR_OVERFLOW_; return 0;
    }
    if (!per_dec_has_bits(dec, (uint64_t)len * 16ULL)) return 0;
    ASN1char16_t *buf = (ASN1char16_t *)dec_alloc_impl(dec, alloc_sz);
    if (!buf) return 0;
    if (len && !per_dec_get_octets(dec, (ASN1octet_t *)buf, byte_len)) { per_dec_free_on_err(dec, buf); return 0; }
    buf[len] = 0;
    out->length = len; out->value = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecChar32String(ASN1decoding_t dec, ASN1char32string_t *out, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1char32string_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len)) return 0;
    ASN1uint32_t byte_len = 0;
    size_t len1 = 0, alloc_sz = 0;
    if (!tt::checked_mul<ASN1uint32_t>(len, 4u, &byte_len) ||
        !tt::checked_add<size_t>(len, 1u, &len1) ||
        !tt::checked_mul<size_t>(len1, 4u, &alloc_sz)) {
        dec->err = ASN1_ERR_OVERFLOW_; return 0;
    }
    if (!per_dec_has_bits(dec, (uint64_t)len * 32ULL)) return 0;
    ASN1char32_t *buf = (ASN1char32_t *)dec_alloc_impl(dec, alloc_sz);
    if (!buf) return 0;
    if (len && !per_dec_get_octets(dec, (ASN1octet_t *)buf, byte_len)) { per_dec_free_on_err(dec, buf); return 0; }
    buf[len] = 0;
    out->length = len; out->value = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecZeroCharString(ASN1decoding_t dec, ASN1ztcharstring_t *out, ASN1uint32_t nbits)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1ztcharstring_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1charstring_t cs{};
    if (!tt_ASN1PERDecCharString(dec, &cs, nbits)) return 0;
    *out = cs.value;
    return 1;
}
static WINAPI int tt_ASN1PERDecZeroCharStringNoAlloc(ASN1decoding_t dec, ASN1uint32_t len, ASN1char_t *out, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_dec(dec)) return 0;
    size_t need = 0;
    if (!tt::checked_add<size_t>(len, 1u, &need)) { dec->err = ASN1_ERR_OVERFLOW_; return 0; }
    if (!out || !tt_mem_writable(out, need)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    if (len && !per_dec_get_octets(dec, (ASN1octet_t *)out, len)) return 0;
    out[len] = 0;
    return 1;
}
static WINAPI int tt_ASN1PERDecZeroChar16String(ASN1decoding_t dec, ASN1ztchar16string_t *out, ASN1uint32_t nbits)
{
    if (!out || !tt_mem_writable(out, sizeof(ASN1ztchar16string_t))) return 0;
    ASN1char16string_t cs{};
    if (!tt_ASN1PERDecChar16String(dec, &cs, nbits)) return 0;
    *out = cs.value;
    return 1;
}
static WINAPI int tt_ASN1PERDecZeroChar32String(ASN1decoding_t dec, ASN1ztchar32string_t *out, ASN1uint32_t nbits)
{
    if (!out || !tt_mem_writable(out, sizeof(ASN1ztchar32string_t))) return 0;
    ASN1char32string_t cs{};
    if (!tt_ASN1PERDecChar32String(dec, &cs, nbits)) return 0;
    *out = cs.value;
    return 1;
}
static WINAPI int tt_ASN1PERDecTableCharString(ASN1decoding_t dec, ASN1charstring_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecCharString(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecTableCharStringNoAlloc(ASN1decoding_t dec, ASN1uint32_t len, ASN1char_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecCharStringNoAlloc(dec, len, out, nbits); }
static WINAPI int tt_ASN1PERDecTableChar16String(ASN1decoding_t dec, ASN1char16string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecChar16String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecTableChar32String(ASN1decoding_t dec, ASN1char32string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecChar32String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecZeroTableCharString(ASN1decoding_t dec, ASN1ztcharstring_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecZeroCharString(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecZeroTableCharStringNoAlloc(ASN1decoding_t dec, ASN1uint32_t len, ASN1char_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecZeroCharStringNoAlloc(dec, len, out, nbits); }
static WINAPI int tt_ASN1PERDecZeroTableChar16String(ASN1decoding_t dec, ASN1ztchar16string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecZeroChar16String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecZeroTableChar32String(ASN1decoding_t dec, ASN1ztchar32string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecZeroChar32String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedCharString(ASN1decoding_t dec, ASN1charstring_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecCharString(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedChar16String(ASN1decoding_t dec, ASN1char16string_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecChar16String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedChar32String(ASN1decoding_t dec, ASN1char32string_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecChar32String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedZeroCharString(ASN1decoding_t dec, ASN1ztcharstring_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecZeroCharString(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedZeroChar16String(ASN1decoding_t dec, ASN1ztchar16string_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecZeroChar16String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedZeroChar32String(ASN1decoding_t dec, ASN1ztchar32string_t *out, ASN1uint32_t nbits) { return tt_ASN1PERDecZeroChar32String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedTableCharString(ASN1decoding_t dec, ASN1charstring_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecCharString(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedTableChar16String(ASN1decoding_t dec, ASN1char16string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecChar16String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedTableChar32String(ASN1decoding_t dec, ASN1char32string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecChar32String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedZeroTableCharString(ASN1decoding_t dec, ASN1ztcharstring_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecZeroCharString(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedZeroTableChar16String(ASN1decoding_t dec, ASN1ztchar16string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecZeroChar16String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecFragmentedZeroTableChar32String(ASN1decoding_t dec, ASN1ztchar32string_t *out, ASN1uint32_t nbits, const ASN1stringtable_t *tbl) { (void)tbl; return tt_ASN1PERDecZeroChar32String(dec, out, nbits); }
static WINAPI int tt_ASN1PERDecMultibyteString(ASN1decoding_t dec, ASN1charstring_t *out) { return tt_ASN1PERDecCharString(dec, out, 8u); }
static WINAPI int tt_ASN1PERDecObjectIdentifier(ASN1decoding_t dec, ASN1objectidentifier_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1objectidentifier_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    *out = nullptr;
    ASN1uint32_t n = 0;
    if (!per_dec_length(dec, &n) || n > MAX_OID_ARCS) { dec->err = ASN1_ERR_CORRUPT_; return 0; }
    if (!per_dec_has_bits(dec, (uint64_t)n * 32ULL)) return 0;
    ASN1objectidentifier_t head = nullptr;
    ASN1objectidentifier_t *tail = &head;
    for (ASN1uint32_t i = 0; i < n; i++) {
        ASN1uint32_t arc = 0;
        if (!per_dec_get_bits(dec, 32u, &arc)) {
            while (head) { auto *nx = head->next; per_dec_free_on_err(dec, head); head = nx; }
            return 0;
        }
        auto *node = (ASN1objectidentifier_s *)dec_alloc_impl(dec, sizeof(ASN1objectidentifier_s));
        if (!node) {
            while (head) { auto *nx = head->next; per_dec_free_on_err(dec, head); head = nx; }
            return 0;
        }
        node->value = arc; node->next = nullptr;
        *tail = node; tail = &node->next;
    }
    *out = head;
    return 1;
}
static WINAPI int tt_ASN1PERDecObjectIdentifier2(ASN1decoding_t dec, ASN1objectidentifier2_t *out)
{
    if (!valid_dec(dec) || !out || !tt_mem_writable(out, sizeof(ASN1objectidentifier2_t))) return 0;
    memset(out, 0, sizeof(ASN1objectidentifier2_t));
    ASN1uint32_t n = 0;
    if (!per_dec_length(dec, &n) || n > 16u) { dec->err = ASN1_ERR_CORRUPT_; return 0; }
    out->count = (ASN1uint16_t)n;
    for (ASN1uint32_t i = 0; i < n; i++) {
        if (!per_dec_get_bits(dec, 32u, &out->value[i])) return 0;
    }
    return 1;
}
static WINAPI int tt_ASN1PERDecGeneralizedTime(ASN1decoding_t dec, ASN1generalizedtime_t *out, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_dec(dec) || !out || !tt_mem_writable(out, sizeof(ASN1generalizedtime_t))) return 0;
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len) || len != sizeof(ASN1generalizedtime_t)) { dec->err = ASN1_ERR_CORRUPT_; return 0; }
    return per_dec_get_octets(dec, (ASN1octet_t *)out, len) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecUTCTime(ASN1decoding_t dec, ASN1utctime_t *out, ASN1uint32_t nbits)
{
    (void)nbits;
    if (!valid_dec(dec) || !out || !tt_mem_writable(out, sizeof(ASN1utctime_t))) return 0;
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len) || len != sizeof(ASN1utctime_t)) { dec->err = ASN1_ERR_CORRUPT_; return 0; }
    return per_dec_get_octets(dec, (ASN1octet_t *)out, len) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecOctetString_FixedSize(ASN1decoding_t dec, ASN1octet_t *out, ASN1uint32_t len)
{
    if (!valid_dec(dec)) return 0;
    if (len && (!out || !tt_mem_writable(out, len))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    return per_dec_get_octets(dec, out, len) ? 1 : 0;
}
static WINAPI int tt_ASN1PERDecOctetString_FixedSizeEx(ASN1decoding_t dec, ASN1octet_t *out, ASN1uint32_t len, ASN1uint32_t ext)
{
    (void)ext;
    return tt_ASN1PERDecOctetString_FixedSize(dec, out, len);
}
static WINAPI int tt_ASN1PERDecOctetString_NoSize(ASN1decoding_t dec, ASN1octetstring_t *out)
{
    if (!valid_dec(dec)) return 0;
    if (!out || !tt_mem_writable(out, sizeof(ASN1octetstring_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t len = 0;
    if (!per_dec_length(dec, &len)) return 0;
    if (!per_dec_has_bits(dec, (uint64_t)len * 8ULL)) return 0;
    ASN1octet_t *buf = len ? (ASN1octet_t *)dec_alloc_impl(dec, len) : nullptr;
    if (len && !buf) return 0;
    if (len && !per_dec_get_octets(dec, buf, len)) { per_dec_free_on_err(dec, buf); return 0; }
    out->length = len; out->value = buf;
    return 1;
}
static WINAPI int tt_ASN1PERDecOctetString_VarSize(ASN1decoding_t dec, ASN1octetstring_t *out, ASN1uint32_t lb, ASN1uint32_t ub)
{
    (void)lb; (void)ub;
    return tt_ASN1PERDecOctetString_NoSize(dec, out);
}
static WINAPI int tt_ASN1PERDecOctetString_VarSizeEx(ASN1decoding_t dec, ASN1octetstring_t *out, ASN1uint32_t lb, ASN1uint32_t ub)
{
    (void)lb; (void)ub;
    return tt_ASN1PERDecOctetString_NoSize(dec, out);
}
static WINAPI int tt_ASN1PERDecSimpleChoice(ASN1decoding_t dec, ASN1uint32_t *choice_out, ASN1uint32_t count, const ASN1PerDecFun_t *fns, void *data)
{
    if (!valid_dec(dec)) return 0;
    if (!choice_out || !tt_mem_writable(choice_out, sizeof(ASN1uint32_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
    ASN1uint32_t ch = 0;
    if (!per_dec_length(dec, &ch) || ch >= count) { dec->err = ASN1_ERR_CHOICE_; return 0; }
    *choice_out = ch;
    if (fns) {
        if (!tt_mem_readable(fns + ch, sizeof(ASN1PerDecFun_t))) { dec->err = ASN1_ERR_BADARGS_; return 0; }
        ASN1PerDecFun_t fn = fns[ch];
        if (fn) {
            if (!tt_code_callable((const void *)fn)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
            tt::AppCall ac;
            return fn(dec, data);
        }
    }
    return 1;
}
static WINAPI int tt_ASN1PERDecSimpleChoiceEx(ASN1decoding_t dec, ASN1uint32_t *choice_out, ASN1uint32_t root_cnt, ASN1uint32_t ext_cnt, const ASN1PerDecFun_t *fns, void *data)
{
    ASN1uint32_t total = 0;
    if (!tt::checked_add<ASN1uint32_t>(root_cnt, ext_cnt, &total)) {
        if (valid_dec(dec)) dec->err = ASN1_ERR_OVERFLOW_;
        return 0;
    }
    return tt_ASN1PERDecSimpleChoice(dec, choice_out, total, fns, data);
}
static WINAPI int tt_ASN1PERDecComplexChoice(ASN1decoding_t dec, ASN1uint32_t *choice_out, ASN1uint32_t root_cnt, ASN1uint32_t ext_cnt, const ASN1PerDecFun_t *fns, void *data)
{
    return tt_ASN1PERDecSimpleChoiceEx(dec, choice_out, root_cnt, ext_cnt, fns, data);
}
static WINAPI int tt_ASN1PERDecSeqOf_NoSize(ASN1decoding_t dec, ASN1uint32_t *count_out, void **items_out, ASN1uint32_t item_size, ASN1PerDecFun_t fn)
{
    if (!valid_dec(dec)) return 0;
    if (!count_out || !items_out ||
        !tt_mem_writable(count_out, sizeof(ASN1uint32_t)) || !tt_mem_writable(items_out, sizeof(void *))) {
        dec->err = ASN1_ERR_BADARGS_; return 0;
    }
    ASN1uint32_t n = 0;
    if (!per_dec_length(dec, &n)) return 0;
    if (n && fn) {
        if (!tt_code_callable((const void *)fn)) { dec->err = ASN1_ERR_BADARGS_; return 0; }
        if (!per_dec_has_bits(dec, n)) return 0;
    }
    size_t total = 0;
    if (!tt::checked_mul<size_t>(n, item_size ? item_size : 1u, &total)) {
        dec->err = ASN1_ERR_OVERFLOW_; return 0;
    }
    void *arr = n ? dec_alloc_impl(dec, total) : nullptr;
    if (n && !arr) return 0;
    if (n && fn) {
        tt::UnwindUndo undo_arr(arr, tracked_free);
        for (ASN1uint32_t i = 0; i < n; i++) {
            int r;
            {
                tt::AppCall ac;
                r = fn(dec, (uint8_t *)arr + (size_t)i * item_size);
            }
            if (!r) {
                undo_arr.end();
                per_dec_free_on_err(dec, arr);
                return 0;
            }
        }
    }
    *count_out = n; *items_out = arr;
    return 1;
}
static WINAPI int tt_ASN1PERDecSeqOf_VarSize(ASN1decoding_t dec, ASN1uint32_t *count_out, void **items_out, ASN1uint32_t item_size, ASN1PerDecFun_t fn, ASN1uint32_t lb, ASN1uint32_t ub)
{
    (void)lb; (void)ub;
    return tt_ASN1PERDecSeqOf_NoSize(dec, count_out, items_out, item_size, fn);
}
static WINAPI void tt_ASN1PERFreeSeqOf(void *items, ASN1uint32_t count, ASN1uint32_t item_size, ASN1FreeFun_t free_fn)
{
    if (!items) return;
    size_t total = 0;
    if (free_fn && tt_code_callable((const void *)free_fn) && count > 0 &&
        tt::checked_mul<size_t>(count, item_size ? item_size : 1u, &total)) {
        tt::UnwindUndo undo_items(items, tracked_free);
        for (ASN1uint32_t i = 0; i < count; i++) {
            tt::AppCall ac;
            free_fn((uint8_t *)items + (size_t)i * item_size);
        }
    }
    tracked_free(items);
}

TT_EXPORTS("msasn1", msasn1,
    /* Module / Encoder / Decoder / World lifecycle & options */
    TT_X(ASN1_CreateModule),
    TT_X(ASN1_CloseModule),
    TT_X(ASN1_CreateEncoder),
    TT_X(ASN1_CloseEncoder),
    TT_X(ASN1_CloseEncoder2),
    TT_X(ASN1_Encode),
    TT_X(ASN1_FreeEncoded),
    TT_X(ASN1_CreateDecoder),
    TT_X(ASN1_CreateDecoderEx),
    TT_X(ASN1_CloseDecoder),
    TT_X(ASN1_Decode),
    TT_X(ASN1_FreeDecoded),
    TT_X(ASN1_SetEncoderOption),
    TT_X(ASN1_GetEncoderOption),
    TT_X(ASN1_SetDecoderOption),
    TT_X(ASN1_GetDecoderOption),
    TT_X(ASN1_CreateWorld),
    TT_X(ASN1_CloseWorld),

    /* Memory & error helpers */
    TT_X(ASN1EncSetError),
    TT_X(ASN1DecSetError),
    TT_X(ASN1EncAlloc),
    TT_X(ASN1EncRealloc),
    TT_X(ASN1EncFree),
    TT_X(ASN1DecAlloc),
    TT_X(ASN1DecRealloc),
    TT_X(ASN1DecFree),
    TT_X(ASN1Free),
    TT_X(ASN1DecAbort),
    TT_X(ASN1EncAbort),
    TT_X(ASN1DecDone),
    TT_X(ASN1EncDone),

    /* BER/DER/CER decoders */
    TT_X(ASN1BERDecTag),
    TT_X(ASN1BERDecPeekTag),
    TT_X(ASN1BERDecLength),
    TT_X(ASN1BERDecExplicitTag),
    TT_X(ASN1BERDecEndOfContents),
    TT_X(ASN1BERDecNotEndOfContents),
    TT_X(ASN1BERDecSkip),
    TT_X(ASN1BERDecFlush),
    TT_X(ASN1BERDecCheck),
    TT_X(ASN1BERDecBool),
    TT_X(ASN1BERDecS8Val),
    TT_X(ASN1BERDecU8Val),
    TT_X(ASN1BERDecS16Val),
    TT_X(ASN1BERDecU16Val),
    TT_X(ASN1BERDecS32Val),
    TT_X(ASN1BERDecU32Val),
    TT_X(ASN1BERDecSXVal),
    TT_X(ASN1BERDecDouble),
    TT_X(ASN1BERDecNull),
    TT_X(ASN1BERDecBitString),
    TT_X(ASN1BERDecBitString2),
    TT_X(ASN1BERDecOctetString),
    TT_X(ASN1BERDecOctetString2),
    TT_X(ASN1BERDecCharString),
    TT_X(ASN1BERDecChar16String),
    TT_X(ASN1BERDecChar32String),
    TT_X(ASN1BERDecMultibyteString),
    TT_X(ASN1BERDecZeroCharString),
    TT_X(ASN1BERDecZeroChar16String),
    TT_X(ASN1BERDecZeroChar32String),
    TT_X(ASN1BERDecZeroMultibyteString),
    TT_X(ASN1BERDecObjectIdentifier),
    TT_X(ASN1BERDecObjectIdentifier2),
    TT_X(ASN1BERDecEoid),
    TT_X(ASN1BEREoid2DotVal),
    TT_X(ASN1BERDecGeneralizedTime),
    TT_X(ASN1BERDecUTCTime),
    TT_X(ASN1BERDecOpenType),
    TT_X(ASN1BERDecOpenType2),
    TT_X(ASN1BERDecUTF8String),

    /* BER/DER/CER encoders */
    TT_X(ASN1BEREncTag),
    TT_X(ASN1BEREncLength),
    TT_X(ASN1BEREncExplicitTag),
    TT_X(ASN1BEREncEndOfContents),
    TT_X(ASN1BEREncCheck),
    TT_X(ASN1BEREncFlush),
    TT_X(ASN1BEREncBool),
    TT_X(ASN1BEREncS32),
    TT_X(ASN1BEREncU32),
    TT_X(ASN1BEREncSX),
    TT_X(ASN1BEREncDouble),
    TT_X(ASN1BEREncNull),
    TT_X(ASN1BEREncRemoveZeroBits),
    TT_X(ASN1BEREncBitString),
    TT_X(ASN1BEREncOctetString),
    TT_X(ASN1BEREncCharString),
    TT_X(ASN1BEREncChar16String),
    TT_X(ASN1BEREncChar32String),
    TT_X(ASN1BEREncMultibyteString),
    TT_X(ASN1BEREncZeroMultibyteString),
    TT_X(ASN1BEREncObjectIdentifier),
    TT_X(ASN1BEREncObjectIdentifier2),
    TT_X(ASN1BEREncEoid),
    TT_X(ASN1BERDotVal2Eoid),
    TT_X(ASN1BEREoid_free),
    TT_X(ASN1BEREncGeneralizedTime),
    TT_X(ASN1BEREncUTCTime),
    TT_X(ASN1BEREncOpenType),
    TT_X(ASN1BEREncUTF8String),
    TT_X(ASN1CEREncBitString),
    TT_X(ASN1CEREncOctetString),
    TT_X(ASN1CEREncCharString),
    TT_X(ASN1CEREncChar16String),
    TT_X(ASN1CEREncChar32String),
    TT_X(ASN1CEREncMultibyteString),
    TT_X(ASN1CEREncZeroMultibyteString),
    TT_X(ASN1CEREncGeneralizedTime),
    TT_X(ASN1CEREncUTCTime),
    TT_X(ASN1CEREncBeginBlk),
    TT_X(ASN1CEREncNewBlkElement),
    TT_X(ASN1CEREncFlushBlkElement),
    TT_X(ASN1CEREncEndBlk),

    /* Comparisons, intx, and free helpers */
    TT_X(ASN1bitstring_cmp),
    TT_X(ASN1octetstring_cmp),
    TT_X(ASN1objectidentifier_cmp),
    TT_X(ASN1objectidentifier2_cmp),
    TT_X(ASN1charstring_cmp),
    TT_X(ASN1char16string_cmp),
    TT_X(ASN1char32string_cmp),
    TT_X(ASN1ztcharstring_cmp),
    TT_X(ASN1ztchar16string_cmp),
    TT_X(ASN1ztchar32string_cmp),
    TT_X(ASN1open_cmp),
    TT_X(ASN1generalizedtime_cmp),
    TT_X(ASN1utctime_cmp),
    TT_X(ASN1intx_cmp),
    TT_X(ASN1intx_setuint32),
    TT_X(ASN1intx_uoctets),
    TT_X(ASN1intx_free),
    TT_X(ASN1intx_add),
    TT_X(ASN1intx_sub),
    TT_X(ASN1intx_dup),
    TT_X(ASN1intx2uint64),
    TT_X(ASN1intx2int32),
    TT_X(ASN1intx2uint32),
    TT_X(ASN1intxisuint32),
    TT_X(ASN1uint32_uoctets),
    TT_X(ASN1int32_octets),
    TT_X(ASN1utf8string_free),
    TT_X(ASN1bitstring_free),
    TT_X(ASN1octetstring_free),
    TT_X(ASN1objectidentifier_free),
    TT_X(ASN1charstring_free),
    TT_X(ASN1char16string_free),
    TT_X(ASN1char32string_free),
    TT_X(ASN1ztcharstring_free),
    TT_X(ASN1ztchar16string_free),
    TT_X(ASN1ztchar32string_free),
    TT_X(ASN1open_free),
    TT_X(ASN1stringtable_free),
    TT_X(ASN1real_free),
    TT_X(ASN1external_free),
    TT_X(ASN1embeddedpdv_free),
    TT_X(ASN1characterstring_free),

    /* PER (ITU-T X.691) codecs (127 exports) */
    TT_X(ASN1PERDecAlignment),
    TT_X(ASN1PERDecBit),
    TT_X(ASN1PERDecBits),
    TT_X(ASN1PERDecBoolean),
    TT_X(ASN1PERDecChar16String),
    TT_X(ASN1PERDecChar32String),
    TT_X(ASN1PERDecCharString),
    TT_X(ASN1PERDecCharStringNoAlloc),
    TT_X(ASN1PERDecComplexChoice),
    TT_X(ASN1PERDecDouble),
    TT_X(ASN1PERDecExtension),
    TT_X(ASN1PERDecFlush),
    TT_X(ASN1PERDecFragmented),
    TT_X(ASN1PERDecFragmentedChar16String),
    TT_X(ASN1PERDecFragmentedChar32String),
    TT_X(ASN1PERDecFragmentedCharString),
    TT_X(ASN1PERDecFragmentedExtension),
    TT_X(ASN1PERDecFragmentedIntx),
    TT_X(ASN1PERDecFragmentedLength),
    TT_X(ASN1PERDecFragmentedTableChar16String),
    TT_X(ASN1PERDecFragmentedTableChar32String),
    TT_X(ASN1PERDecFragmentedTableCharString),
    TT_X(ASN1PERDecFragmentedUIntx),
    TT_X(ASN1PERDecFragmentedZeroChar16String),
    TT_X(ASN1PERDecFragmentedZeroChar32String),
    TT_X(ASN1PERDecFragmentedZeroCharString),
    TT_X(ASN1PERDecFragmentedZeroTableChar16String),
    TT_X(ASN1PERDecFragmentedZeroTableChar32String),
    TT_X(ASN1PERDecFragmentedZeroTableCharString),
    TT_X(ASN1PERDecGeneralizedTime),
    TT_X(ASN1PERDecInteger),
    TT_X(ASN1PERDecMultibyteString),
    TT_X(ASN1PERDecN16Val),
    TT_X(ASN1PERDecN32Val),
    TT_X(ASN1PERDecN8Val),
    TT_X(ASN1PERDecNormallySmallExtension),
    TT_X(ASN1PERDecObjectIdentifier),
    TT_X(ASN1PERDecObjectIdentifier2),
    TT_X(ASN1PERDecOctetString_FixedSize),
    TT_X(ASN1PERDecOctetString_FixedSizeEx),
    TT_X(ASN1PERDecOctetString_NoSize),
    TT_X(ASN1PERDecOctetString_VarSize),
    TT_X(ASN1PERDecOctetString_VarSizeEx),
    TT_X(ASN1PERDecS16Val),
    TT_X(ASN1PERDecS32Val),
    TT_X(ASN1PERDecS8Val),
    TT_X(ASN1PERDecSXVal),
    TT_X(ASN1PERDecSeqOf_NoSize),
    TT_X(ASN1PERDecSeqOf_VarSize),
    TT_X(ASN1PERDecSimpleChoice),
    TT_X(ASN1PERDecSimpleChoiceEx),
    TT_X(ASN1PERDecSkipBits),
    TT_X(ASN1PERDecSkipFragmented),
    TT_X(ASN1PERDecSkipNormallySmall),
    TT_X(ASN1PERDecSkipNormallySmallExtension),
    TT_X(ASN1PERDecSkipNormallySmallExtensionFragmented),
    TT_X(ASN1PERDecTableChar16String),
    TT_X(ASN1PERDecTableChar32String),
    TT_X(ASN1PERDecTableCharString),
    TT_X(ASN1PERDecTableCharStringNoAlloc),
    TT_X(ASN1PERDecU16Val),
    TT_X(ASN1PERDecU32Val),
    TT_X(ASN1PERDecU8Val),
    TT_X(ASN1PERDecUTCTime),
    TT_X(ASN1PERDecUXVal),
    TT_X(ASN1PERDecUnsignedInteger),
    TT_X(ASN1PERDecUnsignedShort),
    TT_X(ASN1PERDecZeroChar16String),
    TT_X(ASN1PERDecZeroChar32String),
    TT_X(ASN1PERDecZeroCharString),
    TT_X(ASN1PERDecZeroCharStringNoAlloc),
    TT_X(ASN1PERDecZeroTableChar16String),
    TT_X(ASN1PERDecZeroTableChar32String),
    TT_X(ASN1PERDecZeroTableCharString),
    TT_X(ASN1PERDecZeroTableCharStringNoAlloc),
    TT_X(ASN1PEREncAlignment),
    TT_X(ASN1PEREncBit),
    TT_X(ASN1PEREncBitIntx),
    TT_X(ASN1PEREncBitVal),
    TT_X(ASN1PEREncBits),
    TT_X(ASN1PEREncBoolean),
    TT_X(ASN1PEREncChar16String),
    TT_X(ASN1PEREncChar32String),
    TT_X(ASN1PEREncCharString),
    TT_X(ASN1PEREncCheckExtensions),
    TT_X(ASN1PEREncComplexChoice),
    TT_X(ASN1PEREncDouble),
    TT_X(ASN1PEREncExtensionBitClear),
    TT_X(ASN1PEREncExtensionBitSet),
    TT_X(ASN1PEREncFlush),
    TT_X(ASN1PEREncFlushFragmentedToParent),
    TT_X(ASN1PEREncFragmented),
    TT_X(ASN1PEREncFragmentedChar16String),
    TT_X(ASN1PEREncFragmentedChar32String),
    TT_X(ASN1PEREncFragmentedCharString),
    TT_X(ASN1PEREncFragmentedIntx),
    TT_X(ASN1PEREncFragmentedLength),
    TT_X(ASN1PEREncFragmentedTableChar16String),
    TT_X(ASN1PEREncFragmentedTableChar32String),
    TT_X(ASN1PEREncFragmentedTableCharString),
    TT_X(ASN1PEREncFragmentedUIntx),
    TT_X(ASN1PEREncGeneralizedTime),
    TT_X(ASN1PEREncInteger),
    TT_X(ASN1PEREncMultibyteString),
    TT_X(ASN1PEREncNormallySmall),
    TT_X(ASN1PEREncNormallySmallBits),
    TT_X(ASN1PEREncObjectIdentifier),
    TT_X(ASN1PEREncObjectIdentifier2),
    TT_X(ASN1PEREncOctetString_FixedSize),
    TT_X(ASN1PEREncOctetString_FixedSizeEx),
    TT_X(ASN1PEREncOctetString_NoSize),
    TT_X(ASN1PEREncOctetString_VarSize),
    TT_X(ASN1PEREncOctetString_VarSizeEx),
    TT_X(ASN1PEREncOctets),
    TT_X(ASN1PEREncRemoveZeroBits),
    TT_X(ASN1PEREncSeqOf_NoSize),
    TT_X(ASN1PEREncSeqOf_VarSize),
    TT_X(ASN1PEREncSimpleChoice),
    TT_X(ASN1PEREncSimpleChoiceEx),
    TT_X(ASN1PEREncTableChar16String),
    TT_X(ASN1PEREncTableChar32String),
    TT_X(ASN1PEREncTableCharString),
    TT_X(ASN1PEREncUTCTime),
    TT_X(ASN1PEREncUnsignedInteger),
    TT_X(ASN1PEREncUnsignedShort),
    TT_X(ASN1PEREncZero),
    TT_X(ASN1PERFreeSeqOf))
