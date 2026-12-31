/*
 * rpcrt4: UUID generation, comparison and string conversion, RPC string freeing, and the
 * exception filter used by MIDL stubs. Remote procedure calls themselves are not implemented
 * (RpcBinding* fail with RPC_S_PROTSEQ_NOT_SUPPORTED-style errors through the stub path).
 */
#include "titania.h"
#include "rpc_server_flag.h"
#include "util/random.h"
#include "util/guid.h"
#include <vector>
#include "com.h"
#include "util/guest_copy.h"
#include "util/sized_read.h"
#include <time.h>

namespace {
constexpr LONG RPC_S_OK = 0, RPC_S_INVALID_STRING_UUID = 1705, RPC_S_UUID_LOCAL_ONLY = 1824, RPC_S_OUT_OF_MEMORY = 14;
static inline __attribute__((always_inline)) int hexval(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
/* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (36 characters, no braces) */
template <class C> static inline __attribute__((always_inline)) LONG parse(const C *s, GUID *g)
{
    if (!s) { memset(g, 0, sizeof *g); return RPC_S_OK; }   /* NULL is the nil UUID ("" is invalid, Win11) */
    uint8_t v[16]; int k = 0;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (s[i] != '-') return RPC_S_INVALID_STRING_UUID; continue; }
        int hi = hexval(s[i]); if (hi < 0) return RPC_S_INVALID_STRING_UUID;
        int lo = hexval(s[++i]); if (lo < 0) return RPC_S_INVALID_STRING_UUID;
        v[k++] = (uint8_t)(hi << 4 | lo);
    }
    if (s[36]) return RPC_S_INVALID_STRING_UUID;
    g->d1 = (DWORD)v[0] << 24 | (DWORD)v[1] << 16 | (DWORD)v[2] << 8 | v[3];
    g->d2 = (WORD)(v[4] << 8 | v[5]);
    g->d3 = (WORD)(v[6] << 8 | v[7]);
    memcpy(g->d4, v + 8, 8);
    return RPC_S_OK;
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static inline __attribute__((always_inline)) bool peek_guid_words(const GUID *p, uint64_t *lo, uint64_t *hi)
{
    int64_t w0, w1;
    if (!tt_peek_i64(p, &w0) || !tt_peek_i64((const char *)p + 8, &w1)) return false;
    *lo = (uint64_t)w0;
    *hi = (uint64_t)w1;
    return true;
}
static inline __attribute__((always_inline)) bool poke_guid_words(GUID *u, uint64_t lo, uint64_t hi)
{
    if (__builtin_expect(((uintptr_t)u & 0xFFFu) > 0xFF0u, 0)) {
        if (!tt_touch_write_byte(u) || !tt_touch_write_byte((uint8_t *)u + 15)) return false;
    }
#if TT_64
    return tt_poke((uint64_t *)u, lo) && tt_poke((uint64_t *)u + 1, hi);
#else
    return tt_poke((uint32_t *)u, (uint32_t)lo) && tt_poke((uint32_t *)u + 1, (uint32_t)(lo >> 32)) &&
           tt_poke((uint32_t *)u + 2, (uint32_t)hi) && tt_poke((uint32_t *)u + 3, (uint32_t)(hi >> 32));
#endif
}
#ifdef __x86_64__
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
#endif
static inline __attribute__((always_inline)) bool getrandom_stack_fast(void *buf, size_t len)
{
#ifdef __x86_64__
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long r = tt_host_syscall3_ms(SYS_getrandom, (long)(uintptr_t)(p + off), (long)(len - off), 0L);
        if (r < 0) {
            if (r == -EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        off += (size_t)r;
    }
    return true;
#else
    return tt_getrandom_full(buf, len);
#endif
}
} // namespace

extern WINAPI void tt_heap_free_ms(void *p);

/* version 4 (random) UUIDs, as Windows has produced since Windows 2000 */
static WINAPI TT_NOSP LONG tt_UuidCreate(GUID *u)
{
    if (!u) return 87;
    uint64_t tmp[2];
    if (!getrandom_stack_fast(tmp, sizeof tmp)) return RPC_S_OUT_OF_MEMORY;
    tmp[0] = (tmp[0] & 0x0FFFFFFFFFFFFFFFull) | 0x4000000000000000ull;
    tmp[1] = (tmp[1] & 0xFFFFFFFFFFFFFF3Full) | 0x0000000000000080ull;
    return poke_guid_words(u, tmp[0], tmp[1]) ? RPC_S_OK : 87;
}
/* version 1 (time-based) UUIDs; the node is a random multicast address (no MAC is exposed), so
 * Windows' answer for that case applies: RPC_S_UUID_LOCAL_ONLY */
static WINAPI LONG tt_UuidCreateSequential(GUID *u)
{
    if (!u || !tt_mem_writable(u, sizeof *u)) return 87;
    static uint8_t node[6]; static uint16_t clock_seq; static uint64_t last;
    static int inited = 0;
    static LONG status = RPC_S_OK;
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    if (!__atomic_load_n(&inited, __ATOMIC_ACQUIRE)) {
        uint16_t seq = 0;
        if (!tt_getrandom_full(&seq, sizeof seq)) return RPC_S_OUT_OF_MEMORY;
        uint8_t cand_node[6] = {};
        LONG cand_status = RPC_S_OK;
        /* the node is the first network adapter's MAC address, as on Windows (stable across runs;
         * programs use it as a hardware id). Run GetAdaptersInfo off-lock. */
        struct ai_head { void *next; DWORD combo; char name[260]; char desc[132]; UINT addrlen; BYTE addr[8]; };
        typedef ULONG (WINAPI *gai_t)(void *, ULONG *);
        static void *gai_slot_ = nullptr;
        gai_t gai = (gai_t)tt_cached_builtin(&gai_slot_, "iphlpapi", "GetAdaptersInfo");
        ULONG len = 0;
        bool ok = false;
        if (gai && gai(nullptr, &len) == 111 /* ERROR_BUFFER_OVERFLOW */ && len >= sizeof(ai_head)) {
            std::vector<unsigned char> b;
            if (!tt_sized_read(len, 111, [&](ULONG &n) { b.resize(n); return gai(b.data(), &n); }))
                for (ai_head *a = (ai_head *)b.data(); a && !ok; a = (ai_head *)a->next)
                    if (a->addrlen == 6) { memcpy(cand_node, a->addr, 6); ok = true; }
        }
        if (!ok) {
            if (!tt_getrandom_full(cand_node, sizeof cand_node)) return RPC_S_OUT_OF_MEMORY;
            cand_node[0] |= 1;
            cand_status = RPC_S_UUID_LOCAL_ONLY;
        }
        tt::ScopedLock l(lock);
        if (!__atomic_load_n(&inited, __ATOMIC_RELAXED)) {
            memcpy(node, cand_node, sizeof node);
            clock_seq = seq;
            status = cand_status;
            __atomic_store_n(&inited, 1, __ATOMIC_RELEASE);
        }
    }
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    /* 100 ns intervals since 1582-10-15 */
    uint64_t t = (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)ts.tv_nsec / 100 + 0x01B21DD213814000ull;
    GUID tmp;
    LONG st;
    {
        tt::ScopedLock l(lock);
        if (t <= last) t = last + 1;
        last = t;
        tmp.d1 = (DWORD)t;
        tmp.d2 = (WORD)(t >> 32);
        tmp.d3 = (WORD)(((t >> 48) & 0x0FFF) | 0x1000);
        tmp.d4[0] = (uint8_t)(((clock_seq >> 8) & 0x3F) | 0x80);
        tmp.d4[1] = (uint8_t)clock_seq;
        memcpy(tmp.d4 + 2, node, 6);
        st = status;
    }
    *u = tmp;
    return st;
}
static WINAPI TT_NOSP LONG tt_UuidCreateNil(GUID *u) { if (u) (void)poke_guid_words(u, 0, 0); return RPC_S_OK; }
static WINAPI TT_NOSP int tt_UuidIsNil(const GUID *u, LONG *st)
{
    uint64_t lo = 0, hi = 0;
    if (u && !peek_guid_words(u, &lo, &hi)) {
        if (st) (void)tt_poke(st, (LONG)87);
        return 0;
    }
    if (st && !tt_poke(st, (LONG)RPC_S_OK)) return 0;
    return (lo | hi) == 0;
}
/* UuidCompare orders by fields, as Windows does (Data1, Data2, Data3, then Data4 bytes) */
static WINAPI TT_NOSP int tt_UuidCompare(const GUID *a, const GUID *b, LONG *st)
{
    uint64_t a0 = 0, a1 = 0, b0 = 0, b1 = 0;
    if ((a && !peek_guid_words(a, &a0, &a1)) || (b && !peek_guid_words(b, &b0, &b1))) {
        if (st) (void)tt_poke(st, (LONG)87);
        return 0;
    }
    if (st && !tt_poke(st, (LONG)RPC_S_OK)) return 0;
    uint32_t ad1 = (uint32_t)a0, bd1 = (uint32_t)b0;
    if (ad1 != bd1) return ad1 < bd1 ? -1 : 1;
    uint16_t ad2 = (uint16_t)(a0 >> 32), bd2 = (uint16_t)(b0 >> 32);
    if (ad2 != bd2) return ad2 < bd2 ? -1 : 1;
    uint16_t ad3 = (uint16_t)(a0 >> 48), bd3 = (uint16_t)(b0 >> 48);
    if (ad3 != bd3) return ad3 < bd3 ? -1 : 1;
    uint64_t ad4 = __builtin_bswap64(a1), bd4 = __builtin_bswap64(b1);
    if (ad4 != bd4) return ad4 < bd4 ? -1 : 1;
    return 0;
}
static WINAPI TT_NOSP int tt_UuidEqual(const GUID *a, const GUID *b, LONG *st)
{
    uint64_t a0 = 0, a1 = 0, b0 = 0, b1 = 0;
    if ((a && !peek_guid_words(a, &a0, &a1)) || (b && !peek_guid_words(b, &b0, &b1))) {
        if (st) (void)tt_poke(st, (LONG)87);
        return 0;
    }
    if (st && !tt_poke(st, (LONG)RPC_S_OK)) return 0;
    return a0 == b0 && a1 == b1;
}
static WINAPI TT_NOSP WORD tt_UuidHash(const GUID *u, LONG *st)
{
    uint64_t lo = 0, hi = 0;
    if (u && !peek_guid_words(u, &lo, &hi)) {
        if (st) (void)tt_poke(st, (LONG)87);
        return 0;
    }
    if (st && !tt_poke(st, (LONG)RPC_S_OK)) return 0;
    uint64_t x = lo ^ hi;
    uint32_t y = (uint32_t)x ^ (uint32_t)(x >> 32);
    return (WORD)(y ^ (y >> 16));
}
/* Win11 26100 formats the UUID unchecked: a NULL one faults (UuidHash and friends take NULL as nil) */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI __attribute__((noinline, cold)) LONG uuid_fault()
{
    ULONG_PTR info[2] = { 0, 0 };
    tt_RaiseException(0xC0000005u, 0, 2, info);
    return 87;   /* a handler continued */
}
static WINAPI TT_NOSP LONG tt_UuidToStringA(const GUID *u, char **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return 87;
    if (!u) return uuid_fault();
    uint64_t lo = 0, hi = 0;
    if (!peek_guid_words(u, &lo, &hi)) return 87;
    char *b = (char *)tt_heap_alloc(37, false);
    if (!b) return RPC_S_OUT_OF_MEMORY;
    GUID g;
    memcpy(&g, &lo, 8);
    memcpy((char *)&g + 8, &hi, 8);
    tt_guid_format_a(g, b, 37, false, false);
    if (!tt_poke(out, b)) { tt_heap_free_ms(b); return 87; }
    return RPC_S_OK;
}
static WINAPI TT_NOSP LONG tt_UuidToStringW(const GUID *u, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return 87;
    if (!u) return uuid_fault();
    uint64_t lo = 0, hi = 0;
    if (!peek_guid_words(u, &lo, &hi)) return 87;
    WCHAR *b = (WCHAR *)tt_heap_alloc(37 * sizeof(WCHAR), false);
    if (!b) return RPC_S_OUT_OF_MEMORY;
    GUID g;
    memcpy(&g, &lo, 8);
    memcpy((char *)&g + 8, &hi, 8);
    tt_guid_format_w(g, b, 37, false, false);
    if (!tt_poke(out, b)) { tt_heap_free_ms(b); return 87; }
    return RPC_S_OK;
}
template <class C>
static inline __attribute__((always_inline)) LONG uuid_from_string_ms(const C *s, GUID *u)
{
    if (!u || !tt_mem_writable(u, sizeof *u)) return 87;
    if (!s) return poke_guid_words(u, 0, 0) ? RPC_S_OK : 87;
    C buf[37];
    for (int i = 0; i < 37; i++) {
        if constexpr (sizeof(C) == 1) {
            uint8_t ch = 0;
            if (!tt_peek_u8(s + i, &ch)) return 87;
            buf[i] = (C)ch;
        } else {
            uint16_t ch = 0;
            if (!tt_peek_u16(s + i, &ch)) return 87;
            buf[i] = (C)ch;
        }
        if (!buf[i]) {
            if (i != 36) return RPC_S_INVALID_STRING_UUID;
            break;
        }
        if (i == 36) return RPC_S_INVALID_STRING_UUID;
    }
    GUID out;
    LONG r = parse(buf, &out);
    if (r != RPC_S_OK) return r;
    uint64_t lo, hi;
    memcpy(&lo, &out, 8);
    memcpy(&hi, (const char *)&out + 8, 8);
    return poke_guid_words(u, lo, hi) ? RPC_S_OK : 87;
}
static WINAPI TT_NOSP LONG tt_UuidFromStringA(const char *s, GUID *u)
{
    return uuid_from_string_ms(s, u);
}
static WINAPI TT_NOSP LONG tt_UuidFromStringW(const WCHAR *s, GUID *u)
{
    return uuid_from_string_ms(s, u);
}
static WINAPI TT_NOSP LONG tt_RpcStringFreeA(char **s)
{
    if (!s) return 87; /* RPC_S_INVALID_ARG */
    void *p = nullptr;
    if (!tt_peek_ptr(s, &p) || !tt_poke(s, (char *)nullptr)) return 87;
    if (p) tt_heap_free_ms(p);
    return RPC_S_OK;
}
static WINAPI TT_NOSP LONG tt_RpcStringFreeW(WCHAR **s)
{
    if (!s) return 87; /* RPC_S_INVALID_ARG */
    void *p = nullptr;
    if (!tt_peek_ptr(s, &p) || !tt_poke(s, (WCHAR *)nullptr)) return 87;
    if (p) tt_heap_free_ms(p);
    return RPC_S_OK;
}
/* MIDL stubs' __except filter (shared by I_RpcExceptionFilter and RpcExceptionFilter):
 * handle everything except the exceptions that must reach the debugger */
int tt_rpc_exception_filter(DWORD code)
{
    switch (code) {
    case 0xC0000005: case 0xC0000006: case 0x80000002: case 0xC000001D: case 0xC0000096:
    case 0xC00000FD: case 0x80000003: case 0xC0000194: case 0xC0000420: case 0xC0000409:
    case 0x80000001: case 0xC00000AA: case 0xC0000235:
        return 0;   /* EXCEPTION_CONTINUE_SEARCH */
    default:
        return 1;   /* EXCEPTION_EXECUTE_HANDLER */
    }
}
static WINAPI int tt_I_RpcExceptionFilter(DWORD code) { return tt_rpc_exception_filter(code); }
static ULONG g_rpc_server_stack_size = 256u << 10;
ULONG tt_rpc_get_server_stack_size(void)
{
    return __atomic_load_n(&g_rpc_server_stack_size, __ATOMIC_ACQUIRE);
}
bool tt_rpc_server_started;
static WINAPI LONG tt_RpcMgmtSetServerStackSize(ULONG n)
{
    /* any value is taken until the process is a server, then none (Windows 11, sweep165 and sweep169 rpc2.*) */
    if (__atomic_load_n(&tt_rpc_server_started, __ATOMIC_RELAXED)) return 1764;   /* RPC_S_CANNOT_SUPPORT */
    __atomic_store_n(&g_rpc_server_stack_size, n ? n : 256u << 10, __ATOMIC_RELEASE);
    return 0;
}

TT_EXPORTS("rpcrt4", rpcrt4,
    TT_X(UuidCreate), TT_X(UuidCreateSequential), TT_X(UuidCreateNil), TT_X(UuidIsNil), TT_X(UuidCompare), TT_X(UuidEqual),
    TT_X(UuidHash), TT_X(UuidToStringA), TT_X(UuidToStringW), TT_X(UuidFromStringA), TT_X(UuidFromStringW),
    TT_X(RpcStringFreeA), TT_X(RpcStringFreeW), TT_X(I_RpcExceptionFilter), TT_X(RpcMgmtSetServerStackSize))
