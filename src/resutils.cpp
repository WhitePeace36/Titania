/*
 * resutils.dll: Windows Failover Cluster Resource Utility API (71 exports).
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/sized_read.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <atomic>
#include <ctype.h>
#include <memory>
#include <set>
#include <string.h>
#include <string>
#include <vector>

namespace {

using HKEY = HANDLE;
constexpr DWORD CLUSPROP_TYPE_ENDMARK_    = 0;
constexpr DWORD CLUSPROP_TYPE_LIST_VALUE_ = 1;
constexpr DWORD CLUSPROP_TYPE_NAME_       = 4;

constexpr DWORD CLUSPROP_FORMAT_UNKNOWN_            = 0;
constexpr DWORD CLUSPROP_FORMAT_BINARY_             = 1;
constexpr DWORD CLUSPROP_FORMAT_DWORD_              = 2;
constexpr DWORD CLUSPROP_FORMAT_SZ_                 = 3;
constexpr DWORD CLUSPROP_FORMAT_EXPAND_SZ_          = 4;
constexpr DWORD CLUSPROP_FORMAT_MULTI_SZ_           = 5;
constexpr DWORD CLUSPROP_FORMAT_ULARGE_INTEGER_     = 6;
constexpr DWORD CLUSPROP_FORMAT_LONG_               = 7;
constexpr DWORD CLUSPROP_FORMAT_EXPANDED_SZ_        = 8;
constexpr DWORD CLUSPROP_FORMAT_SECURITY_DESCRIPTOR_= 9;
constexpr DWORD CLUSPROP_FORMAT_LARGE_INTEGER_      = 10;
constexpr DWORD CLUSPROP_FORMAT_WORD_               = 11;

constexpr DWORD CLUSPROP_SYNTAX_ENDMARK_ = 0x00000000u;
constexpr DWORD CLUSPROP_SYNTAX_NAME_    = (CLUSPROP_TYPE_NAME_ << 16) | CLUSPROP_FORMAT_SZ_;

constexpr DWORD RESUTIL_PROPITEM_READ_ONLY_ = 0x00000001u;
constexpr DWORD RESUTIL_PROPITEM_REQUIRED_  = 0x00000002u;
constexpr DWORD RESUTIL_PROPITEM_SIGNED_    = 0x00000004u;

constexpr DWORD ERROR_BAD_ARGUMENTS_ = 160u;
constexpr DWORD ERROR_MORE_DATA_ = 234u;
constexpr DWORD ERROR_ARITHMETIC_OVERFLOW_ = 534u;
constexpr DWORD ERROR_CLUSTER_NODE_NOT_FOUND_ = 5042u;
constexpr DWORD ERROR_RESOURCE_PROPERTIES_STORED_ = 5024u;

static inline bool param_ptr_ok(const BYTE *base, DWORD off, size_t len)
{
    uintptr_t b = (uintptr_t)base;
    if (!base) return false;
    uintptr_t p = b + (uintptr_t)off;
    if (p < b) return false;
    return p + len >= p;
}

static inline DWORD align_clusprop(DWORD cb)
{
    return (cb + 3u) & ~3u;
}

struct CLUS_WORKER_ {
    HANDLE hThread;
    BOOL Terminate;
};
static_assert(sizeof(CLUS_WORKER_) == (TT_64 ? 16 : 8));

typedef DWORD (WINAPI *PWORKER_START_ROUTINE_)(CLUS_WORKER_ *pWorker, void *lpParameter);

struct WorkerStartCtx {
    CLUS_WORKER_ *worker;
    PWORKER_START_ROUTINE_ fn;
    void *param;
};

struct RESUTIL_PROPERTY_ITEM_ {
    WCHAR *Name;
    WCHAR *KeyName;
    DWORD Format;
    ULONG_PTR DefaultPtr;
    DWORD Minimum;
    DWORD Maximum;
    DWORD Flags;
    DWORD Offset;
};
static_assert(sizeof(RESUTIL_PROPERTY_ITEM_) == (TT_64 ? 48 : 32));

struct CLUSPROP_VALUE_ {
    DWORD Syntax;
    DWORD cbLength;
};

struct SERVICE_STATUS_ {
    DWORD dwServiceType;
    DWORD dwCurrentState;
    DWORD dwControlsAccepted;
    DWORD dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode;
    DWORD dwCheckPoint;
    DWORD dwWaitHint;
};

static void resutil_local_free(void *p)
{
    if (p) tt_LocalFree(p);
}

static bool wstr_ieq_n(const WCHAR *a, size_t alen, const WCHAR *b, size_t blen)
{
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; i++) {
        WCHAR ca = a[i], cb = b[i];
        if (ca < 128 && cb < 128) {
            if (tt_ascii_tolower((uint32_t)ca) != tt_ascii_tolower((uint32_t)cb)) return false;
        } else if (ca != cb) return false;
    }
    return true;
}

static WCHAR *resutil_dup_wstr(const WCHAR *s, size_t len)
{
    size_t bytes = 0;
    if (__builtin_mul_overflow(len + 1, sizeof(WCHAR), &bytes)) return nullptr;
    auto *out = (WCHAR *)tt_local_alloc(bytes, false);
    if (!out) return nullptr;
    if (len) memcpy(out, s, len * sizeof(WCHAR));
    out[len] = 0;
    return out;
}

static WCHAR *resutil_expand_env(const WCHAR *src)
{
    size_t slen = 0;
    if (!src || !tt_safe_cwcsnlen(src, SIZE_MAX / sizeof(WCHAR), &slen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt::guest_array<WCHAR> snap(slen + 1);
    if (!snap.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (slen && !snap.read(src, slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    snap.p[slen] = 0;
    const WCHAR *sp = snap.p;
    typedef DWORD (WINAPI *exp_t)(const WCHAR *, WCHAR *, DWORD);
    static void *s_;
    auto fn = (exp_t)tt_cached_builtin(&s_, "kernel32", "ExpandEnvironmentStringsW");
    if (!fn) return resutil_dup_wstr(sp, slen);
    DWORD need = fn(sp, nullptr, 0);
    if (need == 0) return nullptr;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)need, sizeof(WCHAR), &bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    auto *out = (WCHAR *)tt_local_alloc(bytes, true);
    if (!out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    DWORD got = fn(sp, out, need);
    if (got == 0 || got > need) {
        resutil_local_free(out);
        return nullptr;
    }
    return out;
}

struct ParsedProp {
    std::u16string name;
    DWORD syntax = 0;
    DWORD format = 0;
    const BYTE *data = nullptr;
    DWORD cb = 0;
};

/* Parse and validate a binary CLUSPROP_LIST buffer cleanly with full overflow checks. */
static DWORD parse_clusprop_list(const void *buf, DWORD cbBuf, std::vector<ParsedProp> *out)
{
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (cbBuf < sizeof(DWORD)) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_readable(buf, cbBuf)) return ERROR_INVALID_PARAMETER;
    const BYTE *p = (const BYTE *)buf;
    DWORD count = 0;
    memcpy(&count, p, sizeof(DWORD));
    DWORD off = sizeof(DWORD);
    for (DWORD i = 0; i < count; i++) {
        if (off > cbBuf || cbBuf - off < sizeof(CLUSPROP_VALUE_)) return ERROR_INSUFFICIENT_BUFFER;
        CLUSPROP_VALUE_ nhdr = {};
        memcpy(&nhdr, p + off, sizeof(nhdr));
        off += sizeof(CLUSPROP_VALUE_);
        DWORD naligned = align_clusprop(nhdr.cbLength);
        if (naligned < nhdr.cbLength || naligned > cbBuf - off)
            return ERROR_INSUFFICIENT_BUFFER;
        if (nhdr.Syntax != CLUSPROP_SYNTAX_NAME_)
            return ERROR_INVALID_PARAMETER;
        if (nhdr.cbLength < sizeof(WCHAR) || (nhdr.cbLength & 1u) != 0)
            return ERROR_INVALID_DATA;
        size_t nwlen = nhdr.cbLength / sizeof(WCHAR);
        std::u16string pname;
        pname.reserve(nwlen > 0 ? nwlen - 1 : 0);
        size_t first_nul = 0;
        for (; first_nul < nwlen; first_nul++) {
            WCHAR wc = 0;
            memcpy(&wc, p + off + first_nul * sizeof(WCHAR), sizeof(WCHAR));
            if (wc == 0) break;
            pname.push_back((char16_t)wc);
        }
        if (first_nul + 1 != nwlen) return ERROR_INVALID_DATA;
        off += naligned;

        bool saw_val = false;
        while (true) {
            if (off > cbBuf || cbBuf - off < sizeof(DWORD)) return ERROR_INSUFFICIENT_BUFFER;
            DWORD syn = 0;
            memcpy(&syn, p + off, sizeof(DWORD));
            if (syn == CLUSPROP_SYNTAX_ENDMARK_) {
                off += sizeof(DWORD);
                break;
            }
            if (cbBuf - off < sizeof(CLUSPROP_VALUE_)) return ERROR_INSUFFICIENT_BUFFER;
            CLUSPROP_VALUE_ vhdr = {};
            memcpy(&vhdr, p + off, sizeof(vhdr));
            off += sizeof(CLUSPROP_VALUE_);
            DWORD valigned = align_clusprop(vhdr.cbLength);
            if (valigned < vhdr.cbLength || valigned > cbBuf - off) return ERROR_INSUFFICIENT_BUFFER;
            if (!saw_val && out) {
                ParsedProp pp;
                pp.name = pname;
                pp.syntax = vhdr.Syntax;
                pp.format = vhdr.Syntax & 0xFFFFu;
                pp.data = p + off;
                pp.cb = vhdr.cbLength;
                out->push_back(std::move(pp));
            }
            saw_val = true;
            off += valigned;
        }
        if (!saw_val) return ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}

/* Scan sequentially so matching an earlier property succeeds even if trailing entries are corrupt/truncated,
 * while strictly bounding every read within [buf, buf + cbBuf). */
static DWORD find_clusprop(const void *buf, DWORD cbBuf, const WCHAR *propName,
                           DWORD expectFmt1, DWORD expectFmt2, ParsedProp *found)
{
    std::u16string pname;
    bool oom = false;
    if (!propName || !tt_peek_guest_wstr(propName, pname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    size_t nlen = pname.size();
    if (nlen == 0) return ERROR_INVALID_PARAMETER;
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (cbBuf < sizeof(DWORD)) return ERROR_FILE_NOT_FOUND;
    if (!tt_mem_readable(buf, cbBuf)) return ERROR_INVALID_PARAMETER;
    const BYTE *p = (const BYTE *)buf;
    DWORD count = 0;
    memcpy(&count, p, sizeof(DWORD));
    DWORD off = sizeof(DWORD);
    for (DWORD i = 0; i < count; i++) {
        if (off > cbBuf || cbBuf - off < sizeof(CLUSPROP_VALUE_))
            return ERROR_FILE_NOT_FOUND;
        CLUSPROP_VALUE_ nhdr = {};
        memcpy(&nhdr, p + off, sizeof(nhdr));
        off += sizeof(CLUSPROP_VALUE_);
        DWORD naligned = align_clusprop(nhdr.cbLength);
        bool name_fits = (naligned >= nhdr.cbLength && naligned <= cbBuf - off);
        if (nhdr.Syntax == CLUSPROP_SYNTAX_NAME_) {
            size_t max_wchars = (cbBuf - off) / sizeof(WCHAR);
            bool match = (nlen < max_wchars);
            if (match) {
                for (size_t k = 0; k < nlen; k++) {
                    WCHAR ca = 0, cb = (WCHAR)pname[k];
                    memcpy(&ca, p + off + k * sizeof(WCHAR), sizeof(WCHAR));
                    if (ca == 0 ||
                        (ca < 128 && cb < 128 ? tt_ascii_tolower((uint32_t)ca) != tt_ascii_tolower((uint32_t)cb) : ca != cb)) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    WCHAR term = 0;
                    memcpy(&term, p + off + nlen * sizeof(WCHAR), sizeof(WCHAR));
                    if (term != 0) match = false;
                }
            }
            if (match) {
                if (!name_fits) return ERROR_INVALID_DATA;
                DWORD voff = off + naligned;
                if (voff > cbBuf || cbBuf - voff < sizeof(DWORD))
                    return ERROR_INVALID_DATA;
                DWORD vsyn = 0;
                memcpy(&vsyn, p + voff, sizeof(DWORD));
                if (vsyn == CLUSPROP_SYNTAX_ENDMARK_ || cbBuf - voff < sizeof(CLUSPROP_VALUE_))
                    return ERROR_INVALID_DATA;
                CLUSPROP_VALUE_ vhdr = {};
                memcpy(&vhdr, p + voff, sizeof(vhdr));
                voff += sizeof(CLUSPROP_VALUE_);
                DWORD valigned = align_clusprop(vhdr.cbLength);
                if (valigned < vhdr.cbLength || valigned > cbBuf - voff)
                    return ERROR_INVALID_DATA;
                DWORD fmt = vhdr.Syntax & 0xFFFFu;
                if (expectFmt1 != 0 && fmt != expectFmt1 && (expectFmt2 == 0 || fmt != expectFmt2))
                    return ERROR_INVALID_DATA;
                found->name = std::move(pname);
                found->syntax = vhdr.Syntax;
                found->format = fmt;
                found->data = p + voff;
                found->cb = vhdr.cbLength;
                return ERROR_SUCCESS;
            }
        }
        if (!name_fits) return ERROR_FILE_NOT_FOUND;
        off += naligned;
        while (true) {
            if (off > cbBuf || cbBuf - off < sizeof(DWORD))
                return ERROR_FILE_NOT_FOUND;
            DWORD syn = 0;
            memcpy(&syn, p + off, sizeof(DWORD));
            if (syn == CLUSPROP_SYNTAX_ENDMARK_) {
                off += sizeof(DWORD);
                break;
            }
            if (cbBuf - off < sizeof(CLUSPROP_VALUE_))
                return ERROR_FILE_NOT_FOUND;
            CLUSPROP_VALUE_ vhdr = {};
            memcpy(&vhdr, p + off, sizeof(vhdr));
            off += sizeof(CLUSPROP_VALUE_);
            DWORD valigned = align_clusprop(vhdr.cbLength);
            if (valigned < vhdr.cbLength || valigned > cbBuf - off)
                return ERROR_FILE_NOT_FOUND;
            off += valigned;
        }
    }
    return ERROR_FILE_NOT_FOUND;
}

/* Registry wrappers targeting advapi32 for real Win32 HKEY round-tripping */
static DWORD resutil_reg_query(HKEY hkey, const WCHAR *valName, DWORD *type, BYTE *data, DWORD *cb)
{
    if (!hkey) return ERROR_INVALID_PARAMETER;
    typedef LONG (WINAPI *rq_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    static void *s_;
    auto fn = (rq_t)tt_cached_builtin(&s_, "advapi32", "RegQueryValueExW");
    if (!fn) return ERROR_NOT_SUPPORTED;
    return (DWORD)fn(hkey, valName, nullptr, type, data, cb);
}

static DWORD resutil_reg_set(HKEY hkey, const WCHAR *valName, DWORD type, const BYTE *data, DWORD cb)
{
    if (!hkey) return ERROR_INVALID_PARAMETER;
    typedef LONG (WINAPI *rs_t)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    static void *s_;
    auto fn = (rs_t)tt_cached_builtin(&s_, "advapi32", "RegSetValueExW");
    if (!fn) return ERROR_NOT_SUPPORTED;
    return (DWORD)fn(hkey, valName, 0, type, data, cb);
}

static DWORD resutil_reg_enum(HKEY hkey, DWORD idx, WCHAR *name, DWORD *cchName, DWORD *type, BYTE *data, DWORD *cbData)
{
    if (!hkey) return ERROR_INVALID_PARAMETER;
    typedef LONG (WINAPI *re_t)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
    static void *s_;
    auto fn = (re_t)tt_cached_builtin(&s_, "advapi32", "RegEnumValueW");
    if (!fn) return ERROR_NOT_SUPPORTED;
    return (DWORD)fn(hkey, idx, name, cchName, nullptr, type, data, cbData);
}

static DWORD clusprop_format_to_reg_type(DWORD fmt)
{
    switch (fmt) {
    case CLUSPROP_FORMAT_DWORD_:
    case CLUSPROP_FORMAT_LONG_:
    case CLUSPROP_FORMAT_WORD_: return 4u /* REG_DWORD */;
    case CLUSPROP_FORMAT_SZ_:
    case CLUSPROP_FORMAT_EXPANDED_SZ_: return 1u /* REG_SZ */;
    case CLUSPROP_FORMAT_EXPAND_SZ_: return 2u /* REG_EXPAND_SZ */;
    case CLUSPROP_FORMAT_MULTI_SZ_: return 7u /* REG_MULTI_SZ */;
    case CLUSPROP_FORMAT_LARGE_INTEGER_:
    case CLUSPROP_FORMAT_ULARGE_INTEGER_: return 11u /* REG_QWORD */;
    default: return 3u /* REG_BINARY */;
    }
}

static DWORD reg_type_to_clusprop_format(DWORD regType)
{
    switch (regType) {
    case 4u /* REG_DWORD */: return CLUSPROP_FORMAT_DWORD_;
    case 1u /* REG_SZ */: return CLUSPROP_FORMAT_SZ_;
    case 2u /* REG_EXPAND_SZ */: return CLUSPROP_FORMAT_EXPAND_SZ_;
    case 7u /* REG_MULTI_SZ */: return CLUSPROP_FORMAT_MULTI_SZ_;
    case 11u /* REG_QWORD */: return CLUSPROP_FORMAT_ULARGE_INTEGER_;
    default: return CLUSPROP_FORMAT_BINARY_;
    }
}

static bool append_u32(tt::TryBuf &v, DWORD x)
{
    return v.append(&x, sizeof(x));
}

static bool append_padded(tt::TryBuf &v, const void *data, DWORD cb)
{
    if ((cb && !data) || cb > UINT32_MAX - 3u) return false;
    DWORD aligned = align_clusprop(cb);
    if (cb && !v.append(data, cb)) return false;
    DWORD pad = aligned - cb;
    static const BYTE zeros[4] = {};
    if (pad && !v.append(zeros, pad)) return false;
    return true;
}

static bool append_clusprop_entry(tt::TryBuf &v, const WCHAR *name, size_t nlen,
                                  DWORD format, const void *valData, DWORD valCb)
{
    if (nlen && !name) return false;
    size_t nchars = 0, nbytes_sz = 0;
    if (!tt::checked_add(nlen, (size_t)1u, &nchars) ||
        !tt::checked_mul(nchars, sizeof(WCHAR), &nbytes_sz) ||
        nbytes_sz > UINT32_MAX - 3u)
        return false;
    DWORD nbytes = (DWORD)nbytes_sz;
    DWORD naligned = align_clusprop(nbytes);
    if (!append_u32(v, CLUSPROP_SYNTAX_NAME_) || !append_u32(v, nbytes)) return false;
    if (nlen && !v.append(name, nlen * sizeof(WCHAR))) return false;
    static const BYTE zeros[6] = {};
    DWORD npad = naligned - (DWORD)(nlen * sizeof(WCHAR));
    if (npad && !v.append(zeros, npad)) return false;
    if (!append_u32(v, (CLUSPROP_TYPE_LIST_VALUE_ << 16) | (format & 0xFFFFu)) ||
        !append_u32(v, valCb) ||
        !append_padded(v, valData, valCb) ||
        !append_u32(v, CLUSPROP_SYNTAX_ENDMARK_))
        return false;
    return true;
}

static DWORD finish_out_buffer(const tt::TryBuf &buf, void *pOut, DWORD cbOut,
                               DWORD *pcbReturned, DWORD *pcbRequired,
                               const DWORD *prefix_count = nullptr)
{
    size_t total = buf.size();
    if (prefix_count && !tt::checked_add(total, sizeof(DWORD), &total))
        return ERROR_ARITHMETIC_OVERFLOW_;
    if (total > UINT32_MAX) return ERROR_ARITHMETIC_OVERFLOW_;
    DWORD need = (DWORD)total;
    if (pcbRequired) *pcbRequired = need;
    if (!pOut || cbOut < need) {
        if (pcbReturned) *pcbReturned = 0;
        return ERROR_MORE_DATA_;
    }
    if (!tt_mem_writable(pOut, need)) return ERROR_INVALID_PARAMETER;
    BYTE *dst = (BYTE *)pOut;
    if (prefix_count) {
        memcpy(dst, prefix_count, sizeof(DWORD));
        dst += sizeof(DWORD);
    }
    if (buf.size()) memcpy(dst, buf.data(), buf.size());
    if (pcbReturned) *pcbReturned = need;
    return ERROR_SUCCESS;
}

static bool probe_opt_dword(DWORD *p)
{
    return !p || tt_mem_writable(p, sizeof(DWORD));
}

static DWORD count_prop_table(const RESUTIL_PROPERTY_ITEM_ *tbl, size_t *out_count)
{
    if (!tbl) return ERROR_INVALID_PARAMETER;
    for (size_t i = 0; ; i++) {
        if (i > SIZE_MAX / sizeof(RESUTIL_PROPERTY_ITEM_)) return ERROR_INVALID_PARAMETER;
        RESUTIL_PROPERTY_ITEM_ item{};
        if (!tt_peek_copy(&item, tbl + i, sizeof(item))) return ERROR_INVALID_PARAMETER;
        if (!item.Name) {
            *out_count = i;
            return ERROR_SUCCESS;
        }
        size_t nlen = 0;
        if (!tt_safe_cwcsnlen(item.Name, SIZE_MAX / sizeof(WCHAR), &nlen)) return ERROR_INVALID_PARAMETER;
    }
}

pthread_mutex_t g_worker_ctx_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<WorkerStartCtx *> g_worker_ctxs;

static WINAPI DWORD clus_worker_trampoline(void *arg)
{
    auto *ctx = (WorkerStartCtx *)arg;
    if (!ctx) return ERROR_INVALID_PARAMETER;
    {
        tt::SysvScopedLock lk(g_worker_ctx_lock);
        auto it = g_worker_ctxs.find(ctx);
        if (it == g_worker_ctxs.end()) return ERROR_INVALID_PARAMETER;
        g_worker_ctxs.erase(it);
    }
    CLUS_WORKER_ *w = ctx->worker;
    PWORKER_START_ROUTINE_ fn = ctx->fn;
    void *param = ctx->param;
    free(ctx);
    if (!tt_code_callable((const void *)fn)) return ERROR_INVALID_PARAMETER;
    tt::AppCall app;
    return fn(w, param);
}

} /* anonymous namespace */

/* ================================================================== Worker Threads */

static WINAPI DWORD tt_ClusWorkerStart(void *lpParameter)
{
    return clus_worker_trampoline(lpParameter);
}

static WINAPI DWORD tt_ClusWorkerCreate(CLUS_WORKER_ *lpWorker, PWORKER_START_ROUTINE_ lpStartAddress, void *lpParameter)
{
    if (!lpWorker || !tt_mem_writable(lpWorker, sizeof(CLUS_WORKER_)) ||
        !tt_code_callable((const void *)lpStartAddress))
        return ERROR_INVALID_PARAMETER;
    lpWorker->hThread = nullptr;
    __atomic_store_n(&lpWorker->Terminate, FALSE, __ATOMIC_RELEASE);
    auto *ctx = (WorkerStartCtx *)malloc(sizeof(WorkerStartCtx));
    if (!ctx) return ERROR_NOT_ENOUGH_MEMORY;
    ctx->worker = lpWorker;
    ctx->fn = lpStartAddress;
    ctx->param = lpParameter;
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    static void *s_;
    auto ct = (ct_t)tt_cached_builtin(&s_, "kernel32", "CreateThread");
    if (!ct) { free(ctx); return ERROR_NOT_SUPPORTED; }
    bool tracked = false;
    {
        tt::SysvScopedLock lk(g_worker_ctx_lock);
        if (tt::try_alloc_probe(sizeof(WorkerStartCtx *) + 64u)) {
            g_worker_ctxs.insert(ctx);
            tracked = true;
        }
    }
    if (!tracked) {
        free(ctx);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    DWORD tid = 0;
    HANDLE h = ct(nullptr, 0, clus_worker_trampoline, ctx, 0, &tid);
    if (!h) {
        DWORD err = tt_get_last_error();
        {
            tt::SysvScopedLock lk(g_worker_ctx_lock);
            g_worker_ctxs.erase(ctx);
        }
        free(ctx);
        return err ? err : ERROR_NOT_ENOUGH_MEMORY;
    }
    lpWorker->hThread = h;
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_ClusWorkerCheckTerminate(CLUS_WORKER_ *lpWorker)
{
    if (!lpWorker || !tt_mem_readable(lpWorker, sizeof(CLUS_WORKER_)))
        return TRUE;
    return __atomic_load_n(&lpWorker->Terminate, __ATOMIC_ACQUIRE) != FALSE ? TRUE : FALSE;
}

static WINAPI void tt_ClusWorkerTerminate(CLUS_WORKER_ *lpWorker)
{
    if (!lpWorker || !tt_mem_writable(lpWorker, sizeof(CLUS_WORKER_))) return;
    HANDLE h = lpWorker->hThread;
    if (!h) return;
    __atomic_store_n(&lpWorker->Terminate, TRUE, __ATOMIC_RELEASE);
    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s_w, *s_c;
    auto wfso = (wfso_t)tt_cached_builtin(&s_w, "kernel32", "WaitForSingleObject");
    auto ch = (ch_t)tt_cached_builtin(&s_c, "kernel32", "CloseHandle");
    if (wfso) wfso(h, 0xFFFFFFFFu /* INFINITE */);
    if (ch) ch(h);
    lpWorker->hThread = nullptr;
}

/* ================================================================== String, Path & Env Helpers */

static WINAPI WCHAR *tt_ResUtilDupString(const WCHAR *pszInString)
{
    size_t len = 0;
    if (!pszInString || !tt_safe_cwcsnlen(pszInString, 0x3FFFFFFF, &len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    WCHAR *out = resutil_dup_wstr(pszInString, len);
    if (!out) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return out;
}

static WINAPI WCHAR *tt_ResUtilExpandEnvironmentStrings(const WCHAR *pszSrc)
{
    return resutil_expand_env(pszSrc);
}

static WINAPI BOOL tt_ResUtilIsPathValid(const WCHAR *pszPath)
{
    std::u16string path;
    if (!pszPath || !tt_peek_guest_wstr(pszPath, path) || path.empty())
        return FALSE;
    size_t start = 0;
    if (path.size() >= 2 && path[1] == u':') {
        char16_t c = path[0];
        if (!((c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z'))) return FALSE;
        start = 2;
    }
    for (size_t i = start; i < path.size(); i++) {
        char16_t c = path[i];
        if (c < 0x20 || c == u'<' || c == u'>' || c == u'"' || c == u'|' || c == u'?' || c == u'*' || c == u':')
            return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_ResUtilCreateDirectoryTree(const WCHAR *pszPath)
{
    std::u16string path;
    bool oom = false;
    if (!pszPath || !tt_peek_guest_wstr(pszPath, path, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    size_t len = path.size();
    if (len == 0) return ERROR_INVALID_PARAMETER;
    if (!tt_ResUtilIsPathValid((const WCHAR *)path.c_str())) return ERROR_INVALID_NAME;
    typedef BOOL (WINAPI *cd_t)(const WCHAR *, void *);
    static void *s_;
    auto cd = (cd_t)tt_cached_builtin(&s_, "kernel32", "CreateDirectoryW");
    if (!cd) return ERROR_NOT_SUPPORTED;
    size_t pos = 0;
    if (len >= 2 && path[1] == ':') pos = 2;
    if (pos < len && (path[pos] == '\\' || path[pos] == '/')) pos++;
    while (pos <= len) {
        if (pos == len || path[pos] == '\\' || path[pos] == '/') {
            if (pos > 0) {
                std::u16string sub = path.substr(0, pos);
                if (!cd((const WCHAR *)sub.c_str(), nullptr)) {
                    DWORD err = tt_get_last_error();
                    if (err != ERROR_ALREADY_EXISTS && err != ERROR_ACCESS_DENIED)
                        return err;
                }
            }
        }
        pos++;
    }
    return ERROR_SUCCESS;
}

static WINAPI void *tt_ResUtilGetEnvironmentWithNetName(HANDLE hResource)
{
    if (!hResource) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return nullptr;
}

static WINAPI DWORD tt_ResUtilFreeEnvironment(void *lpEnvironment)
{
    if (!lpEnvironment) return ERROR_INVALID_PARAMETER;
    resutil_local_free(lpEnvironment);
    return ERROR_SUCCESS;
}

/* ================================================================== CLUSPROP Find & Verify */

static WINAPI DWORD tt_ResUtilFindBinaryProperty(const void *pPropertyList, DWORD cbPropertyListSize,
                                                 const WCHAR *pszPropertyName, BYTE **pbPropertyValue,
                                                 DWORD *pcbPropertyValueSize)
{
    if ((pbPropertyValue && !tt_mem_writable(pbPropertyValue, sizeof(*pbPropertyValue))) ||
        (pcbPropertyValueSize && !tt_mem_writable(pcbPropertyValueSize, sizeof(DWORD))))
        return ERROR_INVALID_PARAMETER;
    ParsedProp pp;
    DWORD err = find_clusprop(pPropertyList, cbPropertyListSize, pszPropertyName, CLUSPROP_FORMAT_BINARY_, 0, &pp);
    if (err != ERROR_SUCCESS) return err;
    if (pbPropertyValue) {
        BYTE *copy = (BYTE *)tt_local_alloc(pp.cb ? pp.cb : 1, true);
        if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
        if (pp.cb) memcpy(copy, pp.data, pp.cb);
        if ((pcbPropertyValueSize && !tt_poke_copy(pcbPropertyValueSize, &pp.cb, sizeof(pp.cb))) ||
            !tt_poke_copy(pbPropertyValue, &copy, sizeof(copy))) {
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
    } else if (pcbPropertyValueSize && !tt_poke_copy(pcbPropertyValueSize, &pp.cb, sizeof(pp.cb))) {
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilFindDwordProperty(const void *pPropertyList, DWORD cbPropertyListSize,
                                                const WCHAR *pszPropertyName, DWORD *pdwPropertyValue)
{
    if (pdwPropertyValue && !tt_mem_writable(pdwPropertyValue, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    ParsedProp pp;
    DWORD err = find_clusprop(pPropertyList, cbPropertyListSize, pszPropertyName, CLUSPROP_FORMAT_DWORD_, 0, &pp);
    if (err != ERROR_SUCCESS) return err;
    if (pp.cb < sizeof(DWORD)) return ERROR_INVALID_DATA;
    if (pdwPropertyValue) memcpy(pdwPropertyValue, pp.data, sizeof(DWORD));
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilFindLongProperty(const void *pPropertyList, DWORD cbPropertyListSize,
                                               const WCHAR *pszPropertyName, LONG *plPropertyValue)
{
    if (plPropertyValue && !tt_mem_writable(plPropertyValue, sizeof(LONG)))
        return ERROR_INVALID_PARAMETER;
    ParsedProp pp;
    DWORD err = find_clusprop(pPropertyList, cbPropertyListSize, pszPropertyName, CLUSPROP_FORMAT_LONG_, 0, &pp);
    if (err != ERROR_SUCCESS) return err;
    if (pp.cb < sizeof(LONG)) return ERROR_INVALID_DATA;
    if (plPropertyValue) memcpy(plPropertyValue, pp.data, sizeof(LONG));
    return ERROR_SUCCESS;
}

static DWORD find_sz_prop_common(const void *pPropertyList, DWORD cbPropertyListSize,
                                 const WCHAR *pszPropertyName, WCHAR **ppszPropertyValue,
                                 DWORD fmt1, DWORD fmt2, bool expand)
{
    if (ppszPropertyValue && !tt_mem_writable(ppszPropertyValue, sizeof(*ppszPropertyValue)))
        return ERROR_INVALID_PARAMETER;
    ParsedProp pp;
    DWORD err = find_clusprop(pPropertyList, cbPropertyListSize, pszPropertyName, fmt1, fmt2, &pp);
    if (err != ERROR_SUCCESS) return err;
    if ((pp.cb & 1u) != 0) return ERROR_INVALID_DATA;
    if (ppszPropertyValue) {
        size_t wlen = pp.cb / sizeof(WCHAR);
        const WCHAR *ws = (const WCHAR *)pp.data;
        while (wlen > 0 && ws[wlen - 1] == 0) wlen--;
        WCHAR *dup = resutil_dup_wstr(ws, wlen);
        if (!dup) return ERROR_NOT_ENOUGH_MEMORY;
        WCHAR *out_str = dup;
        if (expand) {
            out_str = resutil_expand_env(dup);
            resutil_local_free(dup);
            if (!out_str) return tt_get_last_error() ? tt_get_last_error() : ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!tt_poke_copy(ppszPropertyValue, &out_str, sizeof(out_str))) {
            resutil_local_free(out_str);
            return ERROR_INVALID_PARAMETER;
        }
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilFindSzProperty(const void *pPropertyList, DWORD cbPropertyListSize,
                                             const WCHAR *pszPropertyName, WCHAR **pszPropertyValue)
{
    return find_sz_prop_common(pPropertyList, cbPropertyListSize, pszPropertyName, pszPropertyValue,
                               CLUSPROP_FORMAT_SZ_, 0, false);
}

static WINAPI DWORD tt_ResUtilFindExpandSzProperty(const void *pPropertyList, DWORD cbPropertyListSize,
                                                   const WCHAR *pszPropertyName, WCHAR **pszPropertyValue)
{
    return find_sz_prop_common(pPropertyList, cbPropertyListSize, pszPropertyName, pszPropertyValue,
                               CLUSPROP_FORMAT_EXPAND_SZ_, 0, false);
}

static WINAPI DWORD tt_ResUtilFindExpandedSzProperty(const void *pPropertyList, DWORD cbPropertyListSize,
                                                     const WCHAR *pszPropertyName, WCHAR **pszPropertyValue)
{
    return find_sz_prop_common(pPropertyList, cbPropertyListSize, pszPropertyName, pszPropertyValue,
                               CLUSPROP_FORMAT_EXPAND_SZ_, CLUSPROP_FORMAT_EXPANDED_SZ_, true);
}

static WINAPI DWORD tt_ResUtilFindMultiSzProperty(const void *pPropertyList, DWORD cbPropertyListSize,
                                                  const WCHAR *pszPropertyName, WCHAR **pszPropertyValue,
                                                  DWORD *pcbPropertyValueSize)
{
    if ((pszPropertyValue && !tt_mem_writable(pszPropertyValue, sizeof(*pszPropertyValue))) ||
        (pcbPropertyValueSize && !tt_mem_writable(pcbPropertyValueSize, sizeof(DWORD))))
        return ERROR_INVALID_PARAMETER;
    ParsedProp pp;
    DWORD err = find_clusprop(pPropertyList, cbPropertyListSize, pszPropertyName, CLUSPROP_FORMAT_MULTI_SZ_, 0, &pp);
    if (err != ERROR_SUCCESS) return err;
    if ((pp.cb & 1u) != 0) return ERROR_INVALID_DATA;
    if (pszPropertyValue) {
        size_t alloc_sz = pp.cb ? pp.cb : (2 * sizeof(WCHAR));
        auto *copy = (WCHAR *)tt_local_alloc(alloc_sz, true);
        if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
        if (pp.cb) memcpy(copy, pp.data, pp.cb);
        if ((pcbPropertyValueSize && !tt_poke_copy(pcbPropertyValueSize, &pp.cb, sizeof(pp.cb))) ||
            !tt_poke_copy(pszPropertyValue, &copy, sizeof(copy))) {
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
    } else if (pcbPropertyValueSize && !tt_poke_copy(pcbPropertyValueSize, &pp.cb, sizeof(pp.cb))) {
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilVerifyPrivatePropertyList(const void *pInPropertyList, DWORD cbInPropertyListSize)
{
    return parse_clusprop_list(pInPropertyList, cbInPropertyListSize, nullptr);
}

/* ================================================================== Single-Property Extraction */

static DWORD check_advance_prop_list(BYTE **ppList, DWORD *pcbList, DWORD step)
{
    if (ppList && pcbList) {
        if (!tt_mem_writable(ppList, sizeof(*ppList)) || !tt_mem_writable(pcbList, sizeof(DWORD)))
            return ERROR_INVALID_PARAMETER;
        if (*pcbList < step) return ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}

static void apply_advance_prop_list(BYTE **ppList, DWORD *pcbList, DWORD step)
{
    if (ppList && pcbList) {
        *ppList += step;
        *pcbList -= step;
    }
}

static WINAPI DWORD tt_ResUtilGetBinaryProperty(BYTE **ppbOutValue, DWORD *pcbOutValueSize,
                                                const CLUSPROP_VALUE_ *pValueStruct,
                                                const BYTE *pbOldValue, DWORD cbOldValueSize,
                                                BYTE **ppPropertyList, DWORD *pcbPropertyListSize)
{
    (void)pbOldValue; (void)cbOldValueSize;
    if (!ppbOutValue || !pcbOutValueSize || !pValueStruct ||
        !tt_mem_writable(ppbOutValue, sizeof(*ppbOutValue)) ||
        !tt_mem_writable(pcbOutValueSize, sizeof(DWORD)) ||
        !tt_mem_readable(pValueStruct, sizeof(CLUSPROP_VALUE_)))
        return ERROR_INVALID_PARAMETER;
    if ((pValueStruct->Syntax & 0xFFFFu) != CLUSPROP_FORMAT_BINARY_) return ERROR_INVALID_DATA;
    DWORD cb = pValueStruct->cbLength;
    if (cb > 0x7FFFFFFCu) return ERROR_INVALID_DATA;
    DWORD step = sizeof(CLUSPROP_VALUE_) + align_clusprop(cb);
    DWORD adv_err = check_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    if (adv_err != ERROR_SUCCESS) return adv_err;
    const BYTE *src = (const BYTE *)(pValueStruct + 1);
    if (cb && !tt_mem_readable(src, cb)) return ERROR_INVALID_PARAMETER;
    BYTE *copy = (BYTE *)tt_local_alloc(cb ? cb : 1, true);
    if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
    if (cb) memcpy(copy, src, cb);
    if (!tt_poke_copy(pcbOutValueSize, &cb, sizeof(cb)) ||
        !tt_poke_copy(ppbOutValue, &copy, sizeof(copy))) {
        resutil_local_free(copy);
        return ERROR_INVALID_PARAMETER;
    }
    apply_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilGetDwordProperty(DWORD *pdwOutValue, const CLUSPROP_VALUE_ *pValueStruct,
                                               DWORD dwOldValue, DWORD dwMinimum, DWORD dwMaximum,
                                               BYTE **ppPropertyList, DWORD *pcbPropertyListSize)
{
    (void)dwOldValue;
    if (!pdwOutValue || !pValueStruct ||
        !tt_mem_writable(pdwOutValue, sizeof(DWORD)) ||
        !tt_mem_readable(pValueStruct, sizeof(CLUSPROP_VALUE_) + sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if ((pValueStruct->Syntax & 0xFFFFu) != CLUSPROP_FORMAT_DWORD_ || pValueStruct->cbLength != sizeof(DWORD))
        return ERROR_INVALID_DATA;
    DWORD step = sizeof(CLUSPROP_VALUE_) + sizeof(DWORD);
    DWORD adv_err = check_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    if (adv_err != ERROR_SUCCESS) return adv_err;
    DWORD val = 0;
    memcpy(&val, pValueStruct + 1, sizeof(DWORD));
    if (dwMinimum <= dwMaximum && (dwMinimum != 0 || dwMaximum != 0)) {
        if (val < dwMinimum || val > dwMaximum) return ERROR_INVALID_PARAMETER;
    }
    *pdwOutValue = val;
    apply_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilGetSzProperty(WCHAR **ppszOutValue, const CLUSPROP_VALUE_ *pValueStruct,
                                            const WCHAR *pszOldValue, BYTE **ppPropertyList, DWORD *pcbPropertyListSize)
{
    (void)pszOldValue;
    if (!ppszOutValue || !pValueStruct ||
        !tt_mem_writable(ppszOutValue, sizeof(*ppszOutValue)) ||
        !tt_mem_readable(pValueStruct, sizeof(CLUSPROP_VALUE_)))
        return ERROR_INVALID_PARAMETER;
    DWORD fmt = pValueStruct->Syntax & 0xFFFFu;
    if (fmt != CLUSPROP_FORMAT_SZ_ && fmt != CLUSPROP_FORMAT_EXPAND_SZ_ && fmt != CLUSPROP_FORMAT_EXPANDED_SZ_)
        return ERROR_INVALID_DATA;
    DWORD cb = pValueStruct->cbLength;
    if ((cb & 1u) != 0 || cb > 0x7FFFFFFCu) return ERROR_INVALID_DATA;
    DWORD step = sizeof(CLUSPROP_VALUE_) + align_clusprop(cb);
    DWORD adv_err = check_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    if (adv_err != ERROR_SUCCESS) return adv_err;
    const WCHAR *src = (const WCHAR *)(pValueStruct + 1);
    if (cb && !tt_mem_readable(src, cb)) return ERROR_INVALID_PARAMETER;
    size_t wlen = cb / sizeof(WCHAR);
    while (wlen > 0 && src[wlen - 1] == 0) wlen--;
    WCHAR *dup = resutil_dup_wstr(src, wlen);
    if (!dup) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke_copy(ppszOutValue, &dup, sizeof(dup))) {
        resutil_local_free(dup);
        return ERROR_INVALID_PARAMETER;
    }
    apply_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilGetMultiSzProperty(WCHAR **ppszOutValue, DWORD *pcbOutValueSize,
                                                 const CLUSPROP_VALUE_ *pValueStruct,
                                                 const WCHAR *pszOldValue, DWORD cbOldValueSize,
                                                 BYTE **ppPropertyList, DWORD *pcbPropertyListSize)
{
    (void)pszOldValue; (void)cbOldValueSize;
    if (!ppszOutValue || !pcbOutValueSize || !pValueStruct ||
        !tt_mem_writable(ppszOutValue, sizeof(*ppszOutValue)) ||
        !tt_mem_writable(pcbOutValueSize, sizeof(DWORD)) ||
        !tt_mem_readable(pValueStruct, sizeof(CLUSPROP_VALUE_)))
        return ERROR_INVALID_PARAMETER;
    if ((pValueStruct->Syntax & 0xFFFFu) != CLUSPROP_FORMAT_MULTI_SZ_ || (pValueStruct->cbLength & 1u) != 0)
        return ERROR_INVALID_DATA;
    DWORD cb = pValueStruct->cbLength;
    if (cb > 0x7FFFFFFCu) return ERROR_INVALID_DATA;
    DWORD step = sizeof(CLUSPROP_VALUE_) + align_clusprop(cb);
    DWORD adv_err = check_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    if (adv_err != ERROR_SUCCESS) return adv_err;
    const BYTE *src = (const BYTE *)(pValueStruct + 1);
    if (cb && !tt_mem_readable(src, cb)) return ERROR_INVALID_PARAMETER;
    auto *copy = (WCHAR *)tt_local_alloc(cb ? cb : 2 * sizeof(WCHAR), true);
    if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
    if (cb) memcpy(copy, src, cb);
    if (!tt_poke_copy(pcbOutValueSize, &cb, sizeof(cb)) ||
        !tt_poke_copy(ppszOutValue, &copy, sizeof(copy))) {
        resutil_local_free(copy);
        return ERROR_INVALID_PARAMETER;
    }
    apply_advance_prop_list(ppPropertyList, pcbPropertyListSize, step);
    return ERROR_SUCCESS;
}

/* ================================================================== Property Tables & Parameter Blocks */

static WINAPI DWORD tt_ResUtilEnumProperties(const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                             WCHAR *pszOutProperties, DWORD cbOutPropertiesSize,
                                             DWORD *pcbBytesReturned, DWORD *pcbRequired)
{
    if (!probe_opt_dword(pcbBytesReturned) || !probe_opt_dword(pcbRequired))
        return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    tt::TryBuf out;
    WCHAR nul = 0;
    for (size_t i = 0; i < n; i++) {
        std::u16string pname;
        bool oom = false;
        if (!tt_peek_guest_wstr(pPropertyTable[i].Name, pname, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        size_t bytes = 0;
        if (!tt::checked_mul(pname.size(), sizeof(WCHAR), &bytes) ||
            (bytes && !out.append(pname.data(), bytes)) ||
            !out.append(&nul, sizeof(WCHAR)))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    /* Double-NUL terminator */
    if (!out.append(&nul, sizeof(WCHAR))) return ERROR_NOT_ENOUGH_MEMORY;
    return finish_out_buffer(out, pszOutProperties, cbOutPropertiesSize, pcbBytesReturned, pcbRequired);
}

static WINAPI DWORD tt_ResUtilGetPropertyFormats(const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                 void *pOutPropertyFormatList, DWORD cbPropertyFormatListSize,
                                                 DWORD *pcbBytesReturned, DWORD *pcbRequired)
{
    if (!probe_opt_dword(pcbBytesReturned) || !probe_opt_dword(pcbRequired))
        return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    tt::TryBuf out;
    DWORD cnt = (DWORD)n;
    for (size_t i = 0; i < n; i++) {
        std::u16string pname;
        bool oom = false;
        if (!tt_peek_guest_wstr(pPropertyTable[i].Name, pname, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        DWORD fmt = pPropertyTable[i].Format;
        if (!append_clusprop_entry(out, (const WCHAR *)pname.c_str(), pname.size(), CLUSPROP_FORMAT_DWORD_, &fmt, sizeof(DWORD)))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    return finish_out_buffer(out, pOutPropertyFormatList, cbPropertyFormatListSize, pcbBytesReturned, pcbRequired, &cnt);
}

static DWORD verify_property_table_impl(const RESUTIL_PROPERTY_ITEM_ *pPropertyTable, void *Reserved,
                                        BOOL bAllowUnknownProperties, const void *pInPropertyList,
                                        DWORD cbInPropertyListSize, BYTE *pOutParams, bool rejectReadOnly)
{
    (void)Reserved;
    if (!pPropertyTable) return ERROR_BAD_ARGUMENTS_;
    struct PropSnap { RESUTIL_PROPERTY_ITEM_ item; std::u16string name; };
    std::vector<PropSnap> table;
    for (size_t i = 0; ; i++) {
        if (i > SIZE_MAX / sizeof(RESUTIL_PROPERTY_ITEM_)) return ERROR_INVALID_PARAMETER;
        RESUTIL_PROPERTY_ITEM_ item = {};
        if (!tt_peek_copy(&item, pPropertyTable + i, sizeof(item))) return ERROR_INVALID_PARAMETER;
        if (!item.Name) break;
        std::u16string pname;
        bool oom = false;
        if (!tt_peek_guest_wstr(item.Name, pname, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(table, table.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        table.push_back({ item, std::move(pname) });
    }
    std::vector<ParsedProp> props;
    DWORD err = parse_clusprop_list(pInPropertyList, cbInPropertyListSize, &props);
    if (err != ERROR_SUCCESS) return err;

    struct PendingDw { DWORD off; DWORD val; };
    struct PendingStr { DWORD off; WCHAR *str; };
    std::vector<PendingDw> pending_dw;
    std::vector<PendingStr> pending_str;
    auto free_staged = [&]() {
        for (const auto &ps : pending_str) resutil_local_free(ps.str);
        pending_str.clear();
    };

    for (const auto &pp : props) {
        const RESUTIL_PROPERTY_ITEM_ *item = nullptr;
        for (const auto &ts : table) {
            if (wstr_ieq_n((const WCHAR *)pp.name.data(), pp.name.size(), (const WCHAR *)ts.name.data(), ts.name.size())) {
                item = &ts.item;
                break;
            }
        }
        if (!item) {
            if (!bAllowUnknownProperties) { free_staged(); return ERROR_INVALID_PARAMETER; }
            continue;
        }
        if (rejectReadOnly && (item->Flags & RESUTIL_PROPITEM_READ_ONLY_)) {
            free_staged();
            return ERROR_INVALID_PARAMETER;
        }
        if (item->Format != pp.format) { free_staged(); return ERROR_INVALID_DATA; }
        if (item->Format == CLUSPROP_FORMAT_DWORD_ || item->Format == CLUSPROP_FORMAT_LONG_) {
            if (pp.cb != sizeof(DWORD)) { free_staged(); return ERROR_INVALID_DATA; }
            DWORD v = 0;
            memcpy(&v, pp.data, sizeof(DWORD));
            if (item->Flags & RESUTIL_PROPITEM_SIGNED_) {
                LONG sv = (LONG)v, smin = (LONG)item->Minimum, smax = (LONG)item->Maximum;
                if ((smin != 0 || smax != 0) && (sv < smin || sv > smax)) { free_staged(); return ERROR_INVALID_DATA; }
            } else if ((item->Minimum != 0 || item->Maximum != 0) && (v < item->Minimum || v > item->Maximum)) {
                free_staged();
                return ERROR_INVALID_DATA;
            }
            if (param_ptr_ok(pOutParams, item->Offset, sizeof(DWORD)) &&
                tt_mem_writable(pOutParams + item->Offset, sizeof(DWORD))) {
                if (!tt::try_vec_grow(pending_dw, pending_dw.size() + 1u)) { free_staged(); return ERROR_NOT_ENOUGH_MEMORY; }
                pending_dw.push_back({ item->Offset, v });
            }
        } else if ((item->Format == CLUSPROP_FORMAT_SZ_ || item->Format == CLUSPROP_FORMAT_EXPAND_SZ_) && pOutParams) {
            if ((pp.cb & 1u) != 0) { free_staged(); return ERROR_INVALID_DATA; }
            if (param_ptr_ok(pOutParams, item->Offset, sizeof(WCHAR *)) &&
                tt_mem_writable(pOutParams + item->Offset, sizeof(WCHAR *))) {
                size_t wlen = pp.cb / sizeof(WCHAR);
                const WCHAR *ws = (const WCHAR *)pp.data;
                while (wlen > 0 && ws[wlen - 1] == 0) wlen--;
                WCHAR *dup = resutil_dup_wstr(ws, wlen);
                if (!dup) { free_staged(); return ERROR_NOT_ENOUGH_MEMORY; }
                bool replaced = false;
                for (auto &ps : pending_str) {
                    if (ps.off == item->Offset) {
                        resutil_local_free(ps.str);
                        ps.str = dup;
                        replaced = true;
                        break;
                    }
                }
                if (!replaced) {
                    if (!tt::try_vec_grow(pending_str, pending_str.size() + 1u)) {
                        resutil_local_free(dup);
                        free_staged();
                        return ERROR_NOT_ENOUGH_MEMORY;
                    }
                    pending_str.push_back({ item->Offset, dup });
                }
            }
        }
    }
    for (const auto &pd : pending_dw) {
        if (!tt_poke_copy(pOutParams + pd.off, &pd.val, sizeof(DWORD))) {
            free_staged();
            return ERROR_NOACCESS;
        }
    }
    for (size_t i = 0; i < pending_str.size(); i++) {
        if (!tt_poke_copy(pOutParams + pending_str[i].off, &pending_str[i].str, sizeof(WCHAR *))) {
            for (size_t j = i; j < pending_str.size(); j++) resutil_local_free(pending_str[j].str);
            return ERROR_NOACCESS;
        }
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilVerifyPropertyTable(const RESUTIL_PROPERTY_ITEM_ *pPropertyTable, void *Reserved,
                                                  BOOL bAllowUnknownProperties, const void *pInPropertyList,
                                                  DWORD cbInPropertyListSize, BYTE *pOutParams)
{
    return verify_property_table_impl(pPropertyTable, Reserved, bAllowUnknownProperties,
                                      pInPropertyList, cbInPropertyListSize, pOutParams, false);
}

static WINAPI DWORD tt_ResUtilPropertyListFromParameterBlock(const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                             void *pOutPropertyList, DWORD *pcbOutPropertyListSize,
                                                             const BYTE *pInParams, DWORD *pcbBytesReturned,
                                                             DWORD *pcbRequired)
{
    if (!pcbOutPropertyListSize || !tt_mem_writable(pcbOutPropertyListSize, sizeof(DWORD)) ||
        !probe_opt_dword(pcbBytesReturned) || !probe_opt_dword(pcbRequired) || !pInParams)
        return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    tt::TryBuf out;
    DWORD cnt = (DWORD)n;
    for (size_t i = 0; i < n; i++) {
        const auto &it = pPropertyTable[i];
        size_t nlen = tt_wcslen(it.Name);
        if (it.Format == CLUSPROP_FORMAT_DWORD_ || it.Format == CLUSPROP_FORMAT_LONG_) {
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(DWORD)) ||
                !tt_mem_readable(pInParams + it.Offset, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
            DWORD v = 0;
            memcpy(&v, pInParams + it.Offset, sizeof(DWORD));
            if (!append_clusprop_entry(out, it.Name, nlen, it.Format, &v, sizeof(DWORD)))
                return ERROR_NOT_ENOUGH_MEMORY;
        } else if (it.Format == CLUSPROP_FORMAT_SZ_ || it.Format == CLUSPROP_FORMAT_EXPAND_SZ_ ||
                   it.Format == CLUSPROP_FORMAT_EXPANDED_SZ_) {
            const WCHAR *s = nullptr;
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(WCHAR *)) ||
                !tt_peek_copy(&s, pInParams + it.Offset, sizeof(WCHAR *))) return ERROR_INVALID_PARAMETER;
            std::u16string tmp;
            if (s) {
                bool oom = false;
                if (!tt_peek_guest_wstr(s, tmp, false, &oom))
                    return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
            }
            size_t tchars = 0, tbytes = 0;
            if (!tt::checked_add(tmp.size(), (size_t)1u, &tchars) ||
                !tt::checked_mul(tchars, sizeof(WCHAR), &tbytes) ||
                tbytes > UINT32_MAX)
                return ERROR_NOT_ENOUGH_MEMORY;
            if (!append_clusprop_entry(out, it.Name, nlen, it.Format, tmp.c_str(), (DWORD)tbytes))
                return ERROR_NOT_ENOUGH_MEMORY;
        } else if (it.Format == CLUSPROP_FORMAT_ULARGE_INTEGER_ || it.Format == CLUSPROP_FORMAT_LARGE_INTEGER_) {
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(ULONGLONG)) ||
                !tt_mem_readable(pInParams + it.Offset, sizeof(ULONGLONG))) return ERROR_INVALID_PARAMETER;
            ULONGLONG qv = 0;
            memcpy(&qv, pInParams + it.Offset, sizeof(ULONGLONG));
            if (!append_clusprop_entry(out, it.Name, nlen, it.Format, &qv, sizeof(ULONGLONG)))
                return ERROR_NOT_ENOUGH_MEMORY;
        } else {
            if (!append_clusprop_entry(out, it.Name, nlen, it.Format, nullptr, 0))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    DWORD res = finish_out_buffer(out, pOutPropertyList, *pcbOutPropertyListSize, pcbBytesReturned, pcbRequired, &cnt);
    if (res == ERROR_SUCCESS) *pcbOutPropertyListSize = (DWORD)(sizeof(DWORD) + out.size());
    return res;
}

static WINAPI DWORD tt_ResUtilDupParameterBlock(BYTE *pOutParams, const BYTE *pInParams,
                                                const RESUTIL_PROPERTY_ITEM_ *pPropertyTable)
{
    if (!pOutParams || !pInParams) return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    for (size_t i = 0; i < n; i++) {
        const auto &it = pPropertyTable[i];
        if (it.Format == CLUSPROP_FORMAT_SZ_ || it.Format == CLUSPROP_FORMAT_EXPAND_SZ_) {
            const WCHAR *src = nullptr;
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(WCHAR *)) ||
                !param_ptr_ok(pOutParams, it.Offset, sizeof(WCHAR *)) ||
                !tt_peek_copy(&src, pInParams + it.Offset, sizeof(WCHAR *)))
                return ERROR_INVALID_PARAMETER;
            WCHAR *dup = nullptr;
            if (src) {
                std::u16string snap;
                bool oom = false;
                if (!tt_peek_guest_wstr(src, snap, false, &oom))
                    return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
                dup = resutil_dup_wstr((const WCHAR *)snap.c_str(), snap.size());
                if (!dup) return ERROR_NOT_ENOUGH_MEMORY;
            }
            if (!tt_poke_copy(pOutParams + it.Offset, &dup, sizeof(WCHAR *))) {
                if (dup) tt_LocalFree(dup);
                return ERROR_INVALID_PARAMETER;
            }
        } else if (it.Format == CLUSPROP_FORMAT_DWORD_ || it.Format == CLUSPROP_FORMAT_LONG_) {
            DWORD val = 0;
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(DWORD)) ||
                !param_ptr_ok(pOutParams, it.Offset, sizeof(DWORD)) ||
                !tt_peek_copy(&val, pInParams + it.Offset, sizeof(DWORD)) ||
                !tt_poke_copy(pOutParams + it.Offset, &val, sizeof(DWORD)))
                return ERROR_INVALID_PARAMETER;
        } else if (it.Format == CLUSPROP_FORMAT_ULARGE_INTEGER_ || it.Format == CLUSPROP_FORMAT_LARGE_INTEGER_) {
            ULONGLONG val = 0;
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(ULONGLONG)) ||
                !param_ptr_ok(pOutParams, it.Offset, sizeof(ULONGLONG)) ||
                !tt_peek_copy(&val, pInParams + it.Offset, sizeof(ULONGLONG)) ||
                !tt_poke_copy(pOutParams + it.Offset, &val, sizeof(ULONGLONG)))
                return ERROR_INVALID_PARAMETER;
        }
    }
    return ERROR_SUCCESS;
}

static WINAPI void tt_ResUtilFreeParameterBlock(BYTE *pOutParams, const BYTE *pInParams,
                                                const RESUTIL_PROPERTY_ITEM_ *pPropertyTable)
{
    if (!pOutParams) return;
    size_t n = 0;
    if (count_prop_table(pPropertyTable, &n) != ERROR_SUCCESS) return;
    for (size_t i = 0; i < n; i++) {
        const auto &it = pPropertyTable[i];
        if (it.Format == CLUSPROP_FORMAT_SZ_ || it.Format == CLUSPROP_FORMAT_EXPAND_SZ_ ||
            it.Format == CLUSPROP_FORMAT_MULTI_SZ_ || it.Format == CLUSPROP_FORMAT_BINARY_) {
            if (!param_ptr_ok(pOutParams, it.Offset, sizeof(void *)) ||
                !tt_mem_writable(pOutParams + it.Offset, sizeof(void *))) continue;
            void *p = nullptr;
            memcpy(&p, pOutParams + it.Offset, sizeof(void *));
            void *defp = nullptr;
            if (param_ptr_ok(pInParams, it.Offset, sizeof(void *)) &&
                tt_mem_readable(pInParams + it.Offset, sizeof(void *)))
                memcpy(&defp, pInParams + it.Offset, sizeof(void *));
            if (p && p != defp) resutil_local_free(p);
            void *zero = nullptr;
            memcpy(pOutParams + it.Offset, &zero, sizeof(void *));
        }
    }
}

/* ================================================================== Registry-Backed Value & Property Helpers */

static WINAPI DWORD tt_ResUtilGetBinaryValue(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                                             BYTE **ppbOutValue, DWORD *pcbOutValueSize)
{
    std::u16string vname;
    bool oom = false;
    if (!hkeyClusterKey || !pszValueName || !tt_peek_guest_wstr(pszValueName, vname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (!ppbOutValue || !pcbOutValueSize ||
        !tt_mem_writable(ppbOutValue, sizeof(*ppbOutValue)) ||
        !tt_mem_writable(pcbOutValueSize, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    *ppbOutValue = nullptr;
    *pcbOutValueSize = 0;
    DWORD type = 0, cb = 0;
    DWORD err = resutil_reg_query(hkeyClusterKey, (const WCHAR *)vname.c_str(), &type, nullptr, &cb);
    if (err != ERROR_SUCCESS) return err;
    BYTE *buf = nullptr;
    err = tt_sized_read(cb, ERROR_MORE_DATA_, [&](DWORD &size) {
        if (buf) resutil_local_free(buf);
        buf = (BYTE *)tt_local_alloc(size ? size : 1, true);
        return buf ? (DWORD)resutil_reg_query(hkeyClusterKey, (const WCHAR *)vname.c_str(), &type, buf, &size) : (DWORD)ERROR_NOT_ENOUGH_MEMORY;
    });
    if (err != ERROR_SUCCESS) { if (buf) resutil_local_free(buf); return err; }
    if (!tt_poke_copy(pcbOutValueSize, &cb, sizeof(cb)) ||
        !tt_poke_copy(ppbOutValue, &buf, sizeof(buf))) {
        if (buf) resutil_local_free(buf);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI WCHAR *tt_ResUtilGetSzValue(HKEY hkeyClusterKey, const WCHAR *pszValueName)
{
    std::u16string vname;
    bool oom = false;
    if (!hkeyClusterKey || !pszValueName || !tt_peek_guest_wstr(pszValueName, vname, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    DWORD type = 0, cb = 0;
    DWORD err = resutil_reg_query(hkeyClusterKey, (const WCHAR *)vname.c_str(), &type, nullptr, &cb);
    if (err != ERROR_SUCCESS) { tt_set_last_error(err); return nullptr; }
    if (type != 1u /* REG_SZ */ && type != 2u /* REG_EXPAND_SZ */) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }
    WCHAR *buf = nullptr;
    err = tt_sized_read(cb, ERROR_MORE_DATA_, [&](DWORD &size) {
        if (buf) resutil_local_free(buf);
        buf = size > 0x7FFFFFFCu ? nullptr : (WCHAR *)tt_local_alloc((size_t)size + sizeof(WCHAR), true);
        return buf ? (DWORD)resutil_reg_query(hkeyClusterKey, (const WCHAR *)vname.c_str(), &type, (BYTE *)buf, &size) : (DWORD)ERROR_NOT_ENOUGH_MEMORY;
    });
    if (err != ERROR_SUCCESS) { if (buf) resutil_local_free(buf); tt_set_last_error(err); return nullptr; }
    return buf;
}

static WINAPI DWORD tt_ResUtilGetDwordValue(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                                            DWORD *pdwOutValue, DWORD dwDefaultValue)
{
    std::u16string vname;
    bool oom = false;
    if (!hkeyClusterKey || !pszValueName || !tt_peek_guest_wstr(pszValueName, vname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (!pdwOutValue || !tt_mem_writable(pdwOutValue, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    DWORD type = 0, val = 0, cb = sizeof(DWORD);
    DWORD err = resutil_reg_query(hkeyClusterKey, (const WCHAR *)vname.c_str(), &type, (BYTE *)&val, &cb);
    if (err == ERROR_FILE_NOT_FOUND) {
        *pdwOutValue = dwDefaultValue;
        return ERROR_SUCCESS;
    }
    if (err != ERROR_SUCCESS) return err;
    if (type != 4u /* REG_DWORD */ || cb != sizeof(DWORD)) return ERROR_INVALID_DATA;
    *pdwOutValue = val;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilSetBinaryValue(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                                             const BYTE *pbNewValue, DWORD cbNewValueSize,
                                             BYTE **ppbOutValue, DWORD *pcbOutValueSize)
{
    std::u16string vname;
    bool oom = false;
    if (!hkeyClusterKey || !pszValueName || !tt_peek_guest_wstr(pszValueName, vname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if ((cbNewValueSize && (!pbNewValue || !tt_mem_readable(pbNewValue, cbNewValueSize))) ||
        (ppbOutValue && !tt_mem_writable(ppbOutValue, sizeof(*ppbOutValue))) ||
        (pcbOutValueSize && !tt_mem_writable(pcbOutValueSize, sizeof(DWORD))))
        return ERROR_INVALID_PARAMETER;
    DWORD err = resutil_reg_set(hkeyClusterKey, (const WCHAR *)vname.c_str(), 3u /* REG_BINARY */, pbNewValue, cbNewValueSize);
    if (err != ERROR_SUCCESS) return err;
    if (ppbOutValue) {
        BYTE *copy = (BYTE *)tt_local_alloc(cbNewValueSize ? cbNewValueSize : 1, true);
        if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
        if (cbNewValueSize) memcpy(copy, pbNewValue, cbNewValueSize);
        BYTE *old = nullptr;
        DWORD old_sz = 0;
        if (!tt_peek_copy(&old, ppbOutValue, sizeof(old)) ||
            (pcbOutValueSize && !tt_peek_copy(&old_sz, pcbOutValueSize, sizeof(old_sz)))) {
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
        if (pcbOutValueSize && !tt_poke_copy(pcbOutValueSize, &cbNewValueSize, sizeof(cbNewValueSize))) {
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
        if (!tt_poke_copy(ppbOutValue, &copy, sizeof(copy))) {
            if (pcbOutValueSize) tt_poke_copy(pcbOutValueSize, &old_sz, sizeof(old_sz));
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
        if (old) resutil_local_free(old);
    } else if (pcbOutValueSize && !tt_poke_copy(pcbOutValueSize, &cbNewValueSize, sizeof(cbNewValueSize))) {
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilSetDwordValue(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                                            DWORD dwNewValue, DWORD *pdwOutValue)
{
    std::u16string vname;
    bool oom = false;
    if (!hkeyClusterKey || !pszValueName || !tt_peek_guest_wstr(pszValueName, vname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (pdwOutValue && !tt_mem_writable(pdwOutValue, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    DWORD err = resutil_reg_set(hkeyClusterKey, (const WCHAR *)vname.c_str(), 4u /* REG_DWORD */, (const BYTE *)&dwNewValue, sizeof(DWORD));
    if (err != ERROR_SUCCESS) return err;
    if (pdwOutValue) *pdwOutValue = dwNewValue;
    return ERROR_SUCCESS;
}

static DWORD set_sz_val_common(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                               const WCHAR *pszNewValue, WCHAR **ppszOutString, DWORD regType)
{
    std::u16string vname, val;
    bool oom = false;
    if (!hkeyClusterKey || !pszValueName || !tt_peek_guest_wstr(pszValueName, vname, false, &oom) ||
        !pszNewValue || !tt_peek_guest_wstr(pszNewValue, val, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    size_t vbytes = 0;
    if (!tt::checked_mul(val.size() + 1u, sizeof(WCHAR), &vbytes) || vbytes > UINT32_MAX ||
        (ppszOutString && !tt_mem_writable(ppszOutString, sizeof(*ppszOutString))))
        return ERROR_INVALID_PARAMETER;
    DWORD err = resutil_reg_set(hkeyClusterKey, (const WCHAR *)vname.c_str(), regType,
                                (const BYTE *)val.c_str(), (DWORD)vbytes);
    if (err != ERROR_SUCCESS) return err;
    if (ppszOutString) {
        WCHAR *dup = resutil_dup_wstr((const WCHAR *)val.c_str(), val.size());
        if (!dup) return ERROR_NOT_ENOUGH_MEMORY;
        WCHAR *old = nullptr;
        if (!tt_peek_copy(&old, ppszOutString, sizeof(old)) ||
            !tt_poke_copy(ppszOutString, &dup, sizeof(dup))) {
            resutil_local_free(dup);
            return ERROR_INVALID_PARAMETER;
        }
        if (old) resutil_local_free(old);
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilSetSzValue(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                                         const WCHAR *pszNewValue, WCHAR **ppszOutString)
{
    return set_sz_val_common(hkeyClusterKey, pszValueName, pszNewValue, ppszOutString, 1u /* REG_SZ */);
}

static WINAPI DWORD tt_ResUtilSetExpandSzValue(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                                               const WCHAR *pszNewValue, WCHAR **ppszOutString)
{
    return set_sz_val_common(hkeyClusterKey, pszValueName, pszNewValue, ppszOutString, 2u /* REG_EXPAND_SZ */);
}

static WINAPI DWORD tt_ResUtilSetMultiSzValue(HKEY hkeyClusterKey, const WCHAR *pszValueName,
                                              const WCHAR *pszNewValue, DWORD cbNewValueSize,
                                              WCHAR **ppszOutValue, DWORD *pcbOutValueSize)
{
    std::u16string vname;
    bool oom = false;
    if (!hkeyClusterKey || !pszValueName || !tt_peek_guest_wstr(pszValueName, vname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if ((cbNewValueSize && (!pszNewValue || !tt_mem_readable(pszNewValue, cbNewValueSize))) ||
        (ppszOutValue && !tt_mem_writable(ppszOutValue, sizeof(*ppszOutValue))) ||
        (pcbOutValueSize && !tt_mem_writable(pcbOutValueSize, sizeof(DWORD))))
        return ERROR_INVALID_PARAMETER;
    DWORD err = resutil_reg_set(hkeyClusterKey, (const WCHAR *)vname.c_str(), 7u /* REG_MULTI_SZ */,
                                (const BYTE *)pszNewValue, cbNewValueSize);
    if (err != ERROR_SUCCESS) return err;
    if (ppszOutValue) {
        auto *copy = (WCHAR *)tt_local_alloc(cbNewValueSize ? cbNewValueSize : 2 * sizeof(WCHAR), true);
        if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
        if (cbNewValueSize) memcpy(copy, pszNewValue, cbNewValueSize);
        WCHAR *old = nullptr;
        DWORD old_sz = 0;
        if (!tt_peek_copy(&old, ppszOutValue, sizeof(old)) ||
            (pcbOutValueSize && !tt_peek_copy(&old_sz, pcbOutValueSize, sizeof(old_sz)))) {
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
        if (pcbOutValueSize && !tt_poke_copy(pcbOutValueSize, &cbNewValueSize, sizeof(cbNewValueSize))) {
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
        if (!tt_poke_copy(ppszOutValue, &copy, sizeof(copy))) {
            if (pcbOutValueSize) tt_poke_copy(pcbOutValueSize, &old_sz, sizeof(old_sz));
            resutil_local_free(copy);
            return ERROR_INVALID_PARAMETER;
        }
        if (old) resutil_local_free(old);
    } else if (pcbOutValueSize && !tt_poke_copy(pcbOutValueSize, &cbNewValueSize, sizeof(cbNewValueSize))) {
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilEnumPrivateProperties(HKEY hkeyClusterKey, WCHAR *pszOutProperties,
                                                    DWORD cbOutPropertiesSize, DWORD *pcbBytesReturned,
                                                    DWORD *pcbRequired)
{
    if (!hkeyClusterKey || !probe_opt_dword(pcbBytesReturned) || !probe_opt_dword(pcbRequired))
        return ERROR_INVALID_PARAMETER;
    tt::TryBuf out;
    WCHAR nul = 0;
    for (DWORD idx = 0; ; idx++) {
        WCHAR name[256] = {};
        DWORD cch = 255;
        DWORD err = resutil_reg_enum(hkeyClusterKey, idx, name, &cch, nullptr, nullptr, nullptr);
        if (err == 259u /* ERROR_NO_MORE_ITEMS */) break;
        if (err != ERROR_SUCCESS) return err;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) ||
            (bytes && !out.append(name, bytes)) ||
            !out.append(&nul, sizeof(WCHAR)))
            return ERROR_NOT_ENOUGH_MEMORY;
        if (idx == UINT32_MAX) break;
    }
    if (!out.append(&nul, sizeof(WCHAR))) return ERROR_NOT_ENOUGH_MEMORY;
    return finish_out_buffer(out, pszOutProperties, cbOutPropertiesSize, pcbBytesReturned, pcbRequired);
}

static WINAPI DWORD tt_ResUtilGetPrivateProperties(HKEY hkeyClusterKey, void *pOutPropertyList,
                                                   DWORD cbOutPropertyListSize, DWORD *pcbBytesReturned,
                                                   DWORD *pcbRequired)
{
    if (!hkeyClusterKey || !probe_opt_dword(pcbBytesReturned) || !probe_opt_dword(pcbRequired))
        return ERROR_INVALID_PARAMETER;
    tt::TryBuf out;
    DWORD count = 0;
    for (DWORD idx = 0; ; idx++) {
        WCHAR name[256] = {};
        DWORD cch = 255, type = 0, cb = 0;
        DWORD err = resutil_reg_enum(hkeyClusterKey, idx, name, &cch, &type, nullptr, &cb);
        if (err == 259u /* ERROR_NO_MORE_ITEMS */) break;
        if (err != ERROR_SUCCESS && err != ERROR_MORE_DATA_) return err;
        std::unique_ptr<BYTE, decltype(&free)> data((BYTE *)calloc(1, cb ? (size_t)cb : 1u), free);
        if (!data) return ERROR_NOT_ENOUGH_MEMORY;
        cch = 255;
        err = resutil_reg_enum(hkeyClusterKey, idx, name, &cch, &type, data.get(), &cb);
        if (err != ERROR_SUCCESS) return err;
        if (!append_clusprop_entry(out, name, cch, reg_type_to_clusprop_format(type), data.get(), cb))
            return ERROR_NOT_ENOUGH_MEMORY;
        count++;
        if (idx == UINT32_MAX) break;
    }
    return finish_out_buffer(out, pOutPropertyList, cbOutPropertyListSize, pcbBytesReturned, pcbRequired, &count);
}

static WINAPI DWORD tt_ResUtilGetPropertySize(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTableItem,
                                              DWORD *pcbOutPropertyListSize, DWORD *pnPropertyCount)
{
    if (!hkeyClusterKey || !pPropertyTableItem || !pcbOutPropertyListSize || !pnPropertyCount ||
        !tt_mem_readable(pPropertyTableItem, sizeof(RESUTIL_PROPERTY_ITEM_)) ||
        !tt_mem_writable(pcbOutPropertyListSize, sizeof(DWORD)) ||
        !tt_mem_writable(pnPropertyCount, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    RESUTIL_PROPERTY_ITEM_ item{};
    if (!tt_peek_copy(&item, pPropertyTableItem, sizeof(item))) return ERROR_INVALID_PARAMETER;
    size_t nlen = 0;
    if (!item.Name || !tt_safe_cwcsnlen(item.Name, 0x3FFFFFFEu, &nlen))
        return ERROR_INVALID_PARAMETER;
    tt::guest_array<WCHAR> name_snap(nlen + 1);
    if (!name_snap.p) return ERROR_NOT_ENOUGH_MEMORY;
    if (nlen && !name_snap.read(item.Name, nlen)) return ERROR_INVALID_PARAMETER;
    name_snap.p[nlen] = 0;
    DWORD type = 0, cb = 0;
    DWORD err = resutil_reg_query(hkeyClusterKey, name_snap.p, &type, nullptr, &cb);
    if (err == ERROR_FILE_NOT_FOUND) {
        cb = (item.Format == CLUSPROP_FORMAT_DWORD_ || item.Format == CLUSPROP_FORMAT_LONG_)
             ? sizeof(DWORD) : sizeof(WCHAR);
    } else if (err != ERROR_SUCCESS) {
        return err;
    }
    if (cb > 0x7FFFFFFCu) return ERROR_ARITHMETIC_OVERFLOW_;
    DWORD name_part = sizeof(CLUSPROP_VALUE_) + align_clusprop((DWORD)((nlen + 1) * sizeof(WCHAR)));
    DWORD val_part = sizeof(CLUSPROP_VALUE_) + align_clusprop(cb) + sizeof(DWORD);
    DWORD cur_sz = 0, cur_cnt = 0;
    if (!tt_peek_u32(pcbOutPropertyListSize, &cur_sz) || !tt_peek_u32(pnPropertyCount, &cur_cnt))
        return ERROR_INVALID_PARAMETER;
    DWORD total = 0, next_sz = 0;
    if (__builtin_add_overflow(name_part, val_part, &total) ||
        __builtin_add_overflow(cur_sz, total, &next_sz))
        return ERROR_ARITHMETIC_OVERFLOW_;
    if (!tt_poke(pcbOutPropertyListSize, next_sz) || !tt_poke(pnPropertyCount, cur_cnt + 1))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilGetProperty(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTableItem,
                                          void **pOutPropertyItem, DWORD *pcbOutPropertyItemSize)
{
    if (!hkeyClusterKey || !pPropertyTableItem || !pOutPropertyItem || !pcbOutPropertyItemSize ||
        !tt_mem_readable(pPropertyTableItem, sizeof(RESUTIL_PROPERTY_ITEM_)) ||
        !tt_mem_writable(pOutPropertyItem, sizeof(*pOutPropertyItem)) ||
        !tt_mem_writable(pcbOutPropertyItemSize, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    RESUTIL_PROPERTY_ITEM_ item{};
    if (!tt_peek_copy(&item, pPropertyTableItem, sizeof(item))) return ERROR_INVALID_PARAMETER;
    size_t nlen = 0;
    if (!item.Name || !tt_safe_cwcsnlen(item.Name, 0x3FFFFFFEu, &nlen))
        return ERROR_INVALID_PARAMETER;
    tt::guest_array<WCHAR> name_snap(nlen + 1);
    if (!name_snap.p) return ERROR_NOT_ENOUGH_MEMORY;
    if (nlen && !name_snap.read(item.Name, nlen)) return ERROR_INVALID_PARAMETER;
    name_snap.p[nlen] = 0;
    DWORD type = 0, cb = 0;
    DWORD err = resutil_reg_query(hkeyClusterKey, name_snap.p, &type, nullptr, &cb);
    std::unique_ptr<BYTE, decltype(&free)> data(nullptr, free);
    if (err == ERROR_SUCCESS) {
        err = tt_sized_read(cb, ERROR_MORE_DATA_, [&](DWORD &size) {
            BYTE *p = (BYTE *)calloc(1, size ? (size_t)size : 1u);
            if (!p) return (DWORD)ERROR_NOT_ENOUGH_MEMORY;
            data.reset(p);
            return (DWORD)resutil_reg_query(hkeyClusterKey, name_snap.p, &type, data.get(), &size);
        });
        if (err != ERROR_SUCCESS) return err;
    } else if (err == ERROR_FILE_NOT_FOUND) {
        if (item.Format == CLUSPROP_FORMAT_DWORD_ || item.Format == CLUSPROP_FORMAT_LONG_) {
            DWORD dv = (DWORD)item.DefaultPtr;
            data.reset((BYTE *)malloc(sizeof(DWORD)));
            if (!data) return ERROR_NOT_ENOUGH_MEMORY;
            memcpy(data.get(), &dv, sizeof(DWORD));
            cb = sizeof(DWORD);
        } else {
            data.reset((BYTE *)calloc(1, sizeof(WCHAR)));
            if (!data) return ERROR_NOT_ENOUGH_MEMORY;
            cb = sizeof(WCHAR);
        }
    } else {
        return err;
    }
    tt::TryBuf entry;
    if (!append_clusprop_entry(entry, name_snap.p, nlen, item.Format, data.get(), cb))
        return ERROR_NOT_ENOUGH_MEMORY;
    if (entry.size() > UINT32_MAX) return ERROR_ARITHMETIC_OVERFLOW_;
    DWORD avail = 0;
    if (!tt_peek_u32(pcbOutPropertyItemSize, &avail)) return ERROR_INVALID_PARAMETER;
    if (avail < entry.size()) return ERROR_MORE_DATA_;
    void *dst = nullptr;
    if (!tt_peek_ptr(pOutPropertyItem, &dst) || !dst || !tt_mem_writable(dst, entry.size()))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke_copy(dst, entry.data(), entry.size())) return ERROR_INVALID_PARAMETER;
    void *next_dst = (BYTE *)dst + entry.size();
    DWORD next_avail = avail - (DWORD)entry.size();
    if (!tt_poke(pOutPropertyItem, next_dst) || !tt_poke(pcbOutPropertyItemSize, next_avail))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static DWORD append_unknown_reg_props(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                      size_t n, tt::TryBuf &out, DWORD *outCount)
{
    DWORD added = 0;
    for (DWORD idx = 0; ; idx++) {
        WCHAR name[256] = {};
        DWORD cch = 255, type = 0, cb = 0;
        DWORD err = resutil_reg_enum(hkeyClusterKey, idx, name, &cch, &type, nullptr, &cb);
        if (err == 259u) break;
        if (err != ERROR_SUCCESS && err != ERROR_MORE_DATA_) return err;
        bool known = false;
        for (size_t i = 0; i < n; i++) {
            if (wstr_ieq_n(name, cch, pPropertyTable[i].Name, tt_wcslen(pPropertyTable[i].Name))) {
                known = true;
                break;
            }
        }
        if (known) {
            if (idx == UINT32_MAX) break;
            continue;
        }
        std::unique_ptr<BYTE, decltype(&free)> data((BYTE *)calloc(1, cb ? (size_t)cb : 1u), free);
        if (!data) return ERROR_NOT_ENOUGH_MEMORY;
        cch = 255;
        err = resutil_reg_enum(hkeyClusterKey, idx, name, &cch, &type, data.get(), &cb);
        if (err != ERROR_SUCCESS) return err;
        if (!append_clusprop_entry(out, name, cch, reg_type_to_clusprop_format(type), data.get(), cb))
            return ERROR_NOT_ENOUGH_MEMORY;
        added++;
        if (idx == UINT32_MAX) break;
    }
    *outCount = added;
    return ERROR_SUCCESS;
}

static DWORD get_properties_common(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                   void *pOutPropertyList, DWORD cbOutPropertyListSize,
                                   DWORD *pcbBytesReturned, DWORD *pcbRequired, bool includeUnknown)
{
    if (!hkeyClusterKey || !probe_opt_dword(pcbBytesReturned) || !probe_opt_dword(pcbRequired))
        return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    tt::TryBuf out;
    DWORD count = 0;
    for (size_t i = 0; i < n; i++) {
        const auto &it = pPropertyTable[i];
        size_t nlen = tt_wcslen(it.Name);
        DWORD type = 0, cb = 0;
        err = resutil_reg_query(hkeyClusterKey, it.Name, &type, nullptr, &cb);
        if (err == ERROR_SUCCESS) {
            std::unique_ptr<BYTE, decltype(&free)> data(nullptr, free);
            err = tt_sized_read(cb, ERROR_MORE_DATA_, [&](DWORD &size) {
                BYTE *p = (BYTE *)calloc(1, size ? (size_t)size : 1u);
                if (!p) return (DWORD)ERROR_NOT_ENOUGH_MEMORY;
                data.reset(p);
                return (DWORD)resutil_reg_query(hkeyClusterKey, it.Name, &type, data.get(), &size);
            });
            if (err != ERROR_SUCCESS) return err;
            if (!append_clusprop_entry(out, it.Name, nlen, it.Format, data.get(), cb))
                return ERROR_NOT_ENOUGH_MEMORY;
            count++;
        } else if (err == ERROR_FILE_NOT_FOUND) {
            if (it.Format == CLUSPROP_FORMAT_DWORD_ || it.Format == CLUSPROP_FORMAT_LONG_) {
                DWORD dv = (DWORD)it.DefaultPtr;
                if (!append_clusprop_entry(out, it.Name, nlen, it.Format, &dv, sizeof(DWORD)))
                    return ERROR_NOT_ENOUGH_MEMORY;
            } else {
                WCHAR empty = 0;
                if (!append_clusprop_entry(out, it.Name, nlen, it.Format, &empty, sizeof(WCHAR)))
                    return ERROR_NOT_ENOUGH_MEMORY;
            }
            count++;
        } else {
            return err;
        }
    }
    if (includeUnknown) {
        DWORD unk_cnt = 0;
        err = append_unknown_reg_props(hkeyClusterKey, pPropertyTable, n, out, &unk_cnt);
        if (err != ERROR_SUCCESS) return err;
        count += unk_cnt;
    }
    return finish_out_buffer(out, pOutPropertyList, cbOutPropertyListSize, pcbBytesReturned, pcbRequired, &count);
}

static WINAPI DWORD tt_ResUtilGetProperties(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                            void *pOutPropertyList, DWORD cbOutPropertyListSize,
                                            DWORD *pcbBytesReturned, DWORD *pcbRequired)
{
    return get_properties_common(hkeyClusterKey, pPropertyTable, pOutPropertyList, cbOutPropertyListSize,
                                 pcbBytesReturned, pcbRequired, false);
}

static WINAPI DWORD tt_ResUtilGetAllProperties(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                               void *pOutPropertyList, DWORD cbOutPropertyListSize,
                                               DWORD *pcbBytesReturned, DWORD *pcbRequired)
{
    return get_properties_common(hkeyClusterKey, pPropertyTable, pOutPropertyList, cbOutPropertyListSize,
                                 pcbBytesReturned, pcbRequired, true);
}

static WINAPI DWORD tt_ResUtilAddUnknownProperties(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                   void *pOutPropertyList, DWORD cbOutPropertyListSize,
                                                   DWORD *pcbBytesReturned, DWORD *pcbRequired)
{
    if (!hkeyClusterKey || !probe_opt_dword(pcbBytesReturned) || !probe_opt_dword(pcbRequired))
        return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;

    tt::TryBuf extra;
    DWORD extra_count = 0;
    err = append_unknown_reg_props(hkeyClusterKey, pPropertyTable, n, extra, &extra_count);
    if (err != ERROR_SUCCESS) return err;

    DWORD existing_bytes = pcbBytesReturned ? *pcbBytesReturned : 0;
    if (existing_bytes > 0) {
        if (!pOutPropertyList || existing_bytes < sizeof(DWORD) || existing_bytes > cbOutPropertyListSize)
            return ERROR_INVALID_PARAMETER;
        err = parse_clusprop_list(pOutPropertyList, existing_bytes, nullptr);
        if (err != ERROR_SUCCESS) return err;
        size_t total = 0;
        if (__builtin_add_overflow((size_t)existing_bytes, extra.size(), &total) || total > UINT32_MAX)
            return ERROR_ARITHMETIC_OVERFLOW_;
        DWORD total_dw = (DWORD)total;
        if (pcbRequired) *pcbRequired = total_dw;
        if (extra_count == 0) return ERROR_SUCCESS;
        if (cbOutPropertyListSize < total_dw) return ERROR_MORE_DATA_;
        if (!tt_mem_writable(pOutPropertyList, total_dw)) return ERROR_INVALID_PARAMETER;
        DWORD existing_count = 0;
        memcpy(&existing_count, pOutPropertyList, sizeof(DWORD));
        DWORD new_count = existing_count + extra_count;
        memcpy((BYTE *)pOutPropertyList + existing_bytes, extra.data(), extra.size());
        memcpy(pOutPropertyList, &new_count, sizeof(DWORD));
        if (pcbBytesReturned) *pcbBytesReturned = total_dw;
        return ERROR_SUCCESS;
    }

    return finish_out_buffer(extra, pOutPropertyList, cbOutPropertyListSize, pcbBytesReturned, pcbRequired, &extra_count);
}

static WINAPI DWORD tt_ResUtilGetPropertiesToParameterBlock(HKEY hkeyClusterKey,
                                                            const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                            BYTE *pOutParams, BOOL bCheckForRequiredProperties,
                                                            WCHAR **pszNameOfPropInError)
{
    if (!hkeyClusterKey || !pOutParams) return ERROR_INVALID_PARAMETER;
    if (pszNameOfPropInError) {
        if (!tt_mem_writable(pszNameOfPropInError, sizeof(*pszNameOfPropInError))) return ERROR_INVALID_PARAMETER;
        *pszNameOfPropInError = nullptr;
    }
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    for (size_t i = 0; i < n; i++) {
        const auto &it = pPropertyTable[i];
        DWORD type = 0, cb = 0;
        err = resutil_reg_query(hkeyClusterKey, it.Name, &type, nullptr, &cb);
        if (err == ERROR_FILE_NOT_FOUND) {
            if (bCheckForRequiredProperties && (it.Flags & RESUTIL_PROPITEM_REQUIRED_)) {
                if (pszNameOfPropInError) *pszNameOfPropInError = resutil_dup_wstr(it.Name, tt_wcslen(it.Name));
                return ERROR_INVALID_PARAMETER;
            }
            if (it.Format == CLUSPROP_FORMAT_DWORD_ || it.Format == CLUSPROP_FORMAT_LONG_) {
                DWORD dv = (DWORD)it.DefaultPtr;
                if (!param_ptr_ok(pOutParams, it.Offset, sizeof(DWORD)) ||
                    !tt_mem_writable(pOutParams + it.Offset, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
                memcpy(pOutParams + it.Offset, &dv, sizeof(DWORD));
            }
            continue;
        }
        if (err != ERROR_SUCCESS) return err;
        if (it.Format == CLUSPROP_FORMAT_DWORD_ || it.Format == CLUSPROP_FORMAT_LONG_) {
            DWORD val = 0;
            cb = sizeof(DWORD);
            err = resutil_reg_query(hkeyClusterKey, it.Name, &type, (BYTE *)&val, &cb);
            if (err != ERROR_SUCCESS) return err;
            if (!param_ptr_ok(pOutParams, it.Offset, sizeof(DWORD)) ||
                !tt_mem_writable(pOutParams + it.Offset, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
            memcpy(pOutParams + it.Offset, &val, sizeof(DWORD));
        } else if (it.Format == CLUSPROP_FORMAT_SZ_ || it.Format == CLUSPROP_FORMAT_EXPAND_SZ_) {
            WCHAR *s = tt_ResUtilGetSzValue(hkeyClusterKey, it.Name);
            if (!s) return tt_get_last_error();
            if (!param_ptr_ok(pOutParams, it.Offset, sizeof(WCHAR *)) ||
                !tt_mem_writable(pOutParams + it.Offset, sizeof(WCHAR *))) {
                resutil_local_free(s);
                return ERROR_INVALID_PARAMETER;
            }
            memcpy(pOutParams + it.Offset, &s, sizeof(WCHAR *));
        }
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilSetPrivatePropertyList(HKEY hkeyClusterKey, const void *pInPropertyList,
                                                     DWORD cbInPropertyListSize)
{
    if (!hkeyClusterKey) return ERROR_INVALID_PARAMETER;
    std::vector<ParsedProp> props;
    DWORD err = parse_clusprop_list(pInPropertyList, cbInPropertyListSize, &props);
    if (err != ERROR_SUCCESS) return err;
    for (const auto &pp : props) {
        std::u16string nm = pp.name;
        nm.push_back(0);
        err = resutil_reg_set(hkeyClusterKey, (const WCHAR *)nm.c_str(),
                              clusprop_format_to_reg_type(pp.format), pp.data, pp.cb);
        if (err != ERROR_SUCCESS) return err;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilSetPropertyTableEx(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                 void *Reserved, BOOL bAllowUnknownProperties,
                                                 const void *pInPropertyList, DWORD cbInPropertyListSize,
                                                 BOOL bForceWrite, BYTE *pOutParams)
{
    if (!hkeyClusterKey) return ERROR_INVALID_PARAMETER;
    DWORD err = verify_property_table_impl(pPropertyTable, Reserved, bAllowUnknownProperties,
                                           pInPropertyList, cbInPropertyListSize, pOutParams, !bForceWrite);
    if (err != ERROR_SUCCESS) return err;
    return tt_ResUtilSetPrivatePropertyList(hkeyClusterKey, pInPropertyList, cbInPropertyListSize);
}

static WINAPI DWORD tt_ResUtilSetPropertyTable(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                               void *Reserved, BOOL bAllowUnknownProperties,
                                               const void *pInPropertyList, DWORD cbInPropertyListSize,
                                               BYTE *pOutParams)
{
    return tt_ResUtilSetPropertyTableEx(hkeyClusterKey, pPropertyTable, Reserved, bAllowUnknownProperties,
                                        pInPropertyList, cbInPropertyListSize, FALSE, pOutParams);
}

static WINAPI DWORD tt_ResUtilSetPropertyParameterBlockEx(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                          void *Reserved, const BYTE *pInParams,
                                                          const void *pInPropertyList, DWORD cbInPropertyListSize,
                                                          BOOL bForceWrite, BYTE *pOutParams)
{
    (void)Reserved;
    if (!hkeyClusterKey || !pInParams) return ERROR_INVALID_PARAMETER;
    if (pInPropertyList && cbInPropertyListSize) {
        DWORD err = tt_ResUtilSetPropertyTableEx(hkeyClusterKey, pPropertyTable, Reserved, TRUE,
                                                 pInPropertyList, cbInPropertyListSize, bForceWrite, pOutParams);
        if (err != ERROR_SUCCESS) return err;
    }
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    for (size_t i = 0; i < n; i++) {
        const auto &it = pPropertyTable[i];
        if (!bForceWrite && (it.Flags & RESUTIL_PROPITEM_READ_ONLY_)) continue;
        if (it.Format == CLUSPROP_FORMAT_DWORD_ || it.Format == CLUSPROP_FORMAT_LONG_) {
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(DWORD)) ||
                !tt_mem_readable(pInParams + it.Offset, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
            DWORD v = 0;
            memcpy(&v, pInParams + it.Offset, sizeof(DWORD));
            err = resutil_reg_set(hkeyClusterKey, it.Name, 4u, (const BYTE *)&v, sizeof(DWORD));
            if (err != ERROR_SUCCESS) return err;
        } else if (it.Format == CLUSPROP_FORMAT_SZ_ || it.Format == CLUSPROP_FORMAT_EXPAND_SZ_) {
            if (!param_ptr_ok(pInParams, it.Offset, sizeof(WCHAR *)) ||
                !tt_mem_readable(pInParams + it.Offset, sizeof(WCHAR *))) return ERROR_INVALID_PARAMETER;
            const WCHAR *s = nullptr;
            memcpy(&s, pInParams + it.Offset, sizeof(WCHAR *));
            if (s) {
                err = set_sz_val_common(hkeyClusterKey, it.Name, s, nullptr,
                                        it.Format == CLUSPROP_FORMAT_EXPAND_SZ_ ? 2u : 1u);
                if (err != ERROR_SUCCESS) return err;
            }
        }
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilSetPropertyParameterBlock(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                        void *Reserved, const BYTE *pInParams,
                                                        const void *pInPropertyList, DWORD cbInPropertyListSize,
                                                        BYTE *pOutParams)
{
    return tt_ResUtilSetPropertyParameterBlockEx(hkeyClusterKey, pPropertyTable, Reserved, pInParams,
                                                 pInPropertyList, cbInPropertyListSize, FALSE, pOutParams);
}

static WINAPI DWORD tt_ResUtilSetUnknownProperties(HKEY hkeyClusterKey, const RESUTIL_PROPERTY_ITEM_ *pPropertyTable,
                                                   const void *pInPropertyList, DWORD cbInPropertyListSize)
{
    if (!hkeyClusterKey) return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    DWORD err = count_prop_table(pPropertyTable, &n);
    if (err != ERROR_SUCCESS) return err;
    std::vector<ParsedProp> props;
    err = parse_clusprop_list(pInPropertyList, cbInPropertyListSize, &props);
    if (err != ERROR_SUCCESS) return err;
    for (const auto &pp : props) {
        bool known = false;
        for (size_t i = 0; i < n; i++) {
            if (wstr_ieq_n((const WCHAR *)pp.name.data(), pp.name.size(),
                           pPropertyTable[i].Name, tt_wcslen(pPropertyTable[i].Name))) {
                known = true;
                break;
            }
        }
        if (known) continue;
        std::u16string nm = pp.name;
        nm.push_back(0);
        err = resutil_reg_set(hkeyClusterKey, (const WCHAR *)nm.c_str(),
                              clusprop_format_to_reg_type(pp.format), pp.data, pp.cb);
        if (err != ERROR_SUCCESS) return err;
    }
    return ERROR_SUCCESS;
}

/* ================================================================== SCM / Service Helpers */

static WINAPI DWORD tt_ResUtilVerifyService(HANDLE hServiceHandle)
{
    if (!hServiceHandle) return ERROR_INVALID_HANDLE;
    typedef BOOL (WINAPI *qss_t)(HANDLE, SERVICE_STATUS_ *);
    static void *s_;
    auto qss = (qss_t)tt_cached_builtin(&s_, "advapi32", "QueryServiceStatus");
    if (!qss) return ERROR_NOT_SUPPORTED;
    SERVICE_STATUS_ ss = {};
    if (!qss(hServiceHandle, &ss)) return tt_get_last_error();
    return (ss.dwCurrentState == 4u /* SERVICE_RUNNING */ || ss.dwCurrentState == 2u /* SERVICE_START_PENDING */)
           ? ERROR_SUCCESS : 1062u /* ERROR_SERVICE_NOT_ACTIVE */;
}

static WINAPI DWORD tt_ResUtilStopService(HANDLE hServiceHandle)
{
    if (!hServiceHandle) return ERROR_INVALID_HANDLE;
    typedef BOOL (WINAPI *cs_t)(HANDLE, DWORD, SERVICE_STATUS_ *);
    static void *s_;
    auto cs = (cs_t)tt_cached_builtin(&s_, "advapi32", "ControlService");
    if (!cs) return ERROR_NOT_SUPPORTED;
    SERVICE_STATUS_ ss = {};
    if (!cs(hServiceHandle, 1u /* SERVICE_CONTROL_STOP */, &ss)) {
        DWORD err = tt_get_last_error();
        return (err == 1062u /* ERROR_SERVICE_NOT_ACTIVE */) ? ERROR_SUCCESS : err;
    }
    return ERROR_SUCCESS;
}

static HANDLE resutil_open_service(const WCHAR *pszServiceName, DWORD access, DWORD *outErr)
{
    size_t len = 0;
    if (!pszServiceName || !tt_safe_wcsnlen(pszServiceName, 256, &len) || len == 0) {
        *outErr = ERROR_INVALID_PARAMETER;
        return nullptr;
    }
    typedef HANDLE (WINAPI *oscm_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *osvc_t)(HANDLE, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *cshm_t)(HANDLE);
    static void *s_m, *s_o, *s_c;
    auto oscm = (oscm_t)tt_cached_builtin(&s_m, "advapi32", "OpenSCManagerW");
    auto osvc = (osvc_t)tt_cached_builtin(&s_o, "advapi32", "OpenServiceW");
    auto cshm = (cshm_t)tt_cached_builtin(&s_c, "advapi32", "CloseServiceHandle");
    if (!oscm || !osvc || !cshm) { *outErr = ERROR_NOT_SUPPORTED; return nullptr; }
    HANDLE scm = oscm(nullptr, nullptr, 0x0001u /* SC_MANAGER_CONNECT */);
    if (!scm) { *outErr = tt_get_last_error(); return nullptr; }
    HANDLE svc = osvc(scm, pszServiceName, access);
    if (!svc) *outErr = tt_get_last_error();
    else *outErr = ERROR_SUCCESS;
    cshm(scm);
    return svc;
}

static WINAPI DWORD tt_ResUtilStartResourceService(const WCHAR *pszServiceName, HANDLE *phServiceHandle)
{
    if (phServiceHandle) {
        if (!tt_mem_writable(phServiceHandle, sizeof(HANDLE))) return ERROR_INVALID_PARAMETER;
        *phServiceHandle = nullptr;
    }
    DWORD err = ERROR_SUCCESS;
    HANDLE svc = resutil_open_service(pszServiceName, 0x0014u /* SERVICE_START | SERVICE_QUERY_STATUS */, &err);
    if (!svc) return err;
    typedef BOOL (WINAPI *ss_t)(HANDLE, DWORD, const WCHAR **);
    typedef BOOL (WINAPI *cshm_t)(HANDLE);
    static void *s_s, *s_c;
    auto ss = (ss_t)tt_cached_builtin(&s_s, "advapi32", "StartServiceW");
    auto cshm = (cshm_t)tt_cached_builtin(&s_c, "advapi32", "CloseServiceHandle");
    if (!ss || !ss(svc, 0, nullptr)) {
        err = tt_get_last_error();
        if (err == 1056u /* ERROR_SERVICE_ALREADY_RUNNING */) err = ERROR_SUCCESS;
    }
    if (err == ERROR_SUCCESS && phServiceHandle) *phServiceHandle = svc;
    else if (cshm) cshm(svc);
    return err;
}

static WINAPI DWORD tt_ResUtilVerifyResourceService(const WCHAR *pszServiceName)
{
    DWORD err = ERROR_SUCCESS;
    HANDLE svc = resutil_open_service(pszServiceName, 0x0004u /* SERVICE_QUERY_STATUS */, &err);
    if (!svc) return err;
    err = tt_ResUtilVerifyService(svc);
    typedef BOOL (WINAPI *cshm_t)(HANDLE);
    static void *s_c;
    auto cshm = (cshm_t)tt_cached_builtin(&s_c, "advapi32", "CloseServiceHandle");
    if (cshm) cshm(svc);
    return err;
}

static WINAPI DWORD tt_ResUtilStopResourceService(const WCHAR *pszServiceName)
{
    DWORD err = ERROR_SUCCESS;
    HANDLE svc = resutil_open_service(pszServiceName, 0x0024u /* SERVICE_STOP | SERVICE_QUERY_STATUS */, &err);
    if (!svc) return err;
    err = tt_ResUtilStopService(svc);
    typedef BOOL (WINAPI *cshm_t)(HANDLE);
    static void *s_c;
    auto cshm = (cshm_t)tt_cached_builtin(&s_c, "advapi32", "CloseServiceHandle");
    if (cshm) cshm(svc);
    return err;
}

static WINAPI DWORD tt_ResUtilSetResourceServiceStartParameters(const WCHAR *pszServiceName, HANDLE schSCMHandle,
                                                                HANDLE *phService, void *pfnLogEvent,
                                                                HANDLE hResourceHandle)
{
    (void)pfnLogEvent; (void)hResourceHandle;
    size_t len = 0;
    if (!pszServiceName || !tt_safe_wcsnlen(pszServiceName, 256, &len) || len == 0 ||
        !schSCMHandle || !phService || !tt_mem_writable(phService, sizeof(HANDLE)))
        return ERROR_INVALID_PARAMETER;
    *phService = nullptr;
    typedef HANDLE (WINAPI *osvc_t)(HANDLE, const WCHAR *, DWORD);
    static void *s_;
    auto osvc = (osvc_t)tt_cached_builtin(&s_, "advapi32", "OpenServiceW");
    if (!osvc) return ERROR_NOT_SUPPORTED;
    HANDLE svc = osvc(schSCMHandle, pszServiceName, 0x0003u /* SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG */);
    if (!svc) return tt_get_last_error();
    *phService = svc;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResUtilSetResourceServiceEnvironment(const WCHAR *pszServiceName, HANDLE hResource,
                                                            void *pfnLogEvent, HANDLE hResourceHandle)
{
    (void)pfnLogEvent; (void)hResourceHandle;
    size_t len = 0;
    if (!pszServiceName || !tt_safe_wcsnlen(pszServiceName, 256, &len) || len == 0 || !hResource)
        return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_ResUtilTerminateServiceProcessFromResDll(DWORD dwServicePid, BOOL bOffline,
                                                                 DWORD *pdwResourceState, void *pfnLogEvent,
                                                                 HANDLE hResourceHandle)
{
    (void)bOffline; (void)pfnLogEvent; (void)hResourceHandle;
    if (pdwResourceState && !tt_mem_writable(pdwResourceState, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (dwServicePid == 0) return ERROR_INVALID_PARAMETER;
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *tp_t)(HANDLE, UINT);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s_o, *s_t, *s_c;
    auto op = (op_t)tt_cached_builtin(&s_o, "kernel32", "OpenProcess");
    auto tp = (tp_t)tt_cached_builtin(&s_t, "kernel32", "TerminateProcess");
    auto ch = (ch_t)tt_cached_builtin(&s_c, "kernel32", "CloseHandle");
    if (!op || !tp || !ch) return ERROR_NOT_SUPPORTED;
    HANDLE hp = op(0x0001u /* PROCESS_TERMINATE */, FALSE, dwServicePid);
    if (!hp) return tt_get_last_error();
    BOOL ok = tp(hp, 1);
    DWORD err = ok ? ERROR_SUCCESS : tt_get_last_error();
    ch(hp);
    if (ok && pdwResourceState) *pdwResourceState = 3u /* ClusterResourceOffline */;
    return err;
}

/* ================================================================== Cluster Resource & Dependency Helpers */

static WINAPI BOOL tt_ResUtilResourcesEqual(HANDLE hSelf, HANDLE hResource)
{
    if (!hSelf || !hResource) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (hSelf == hResource) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI BOOL tt_ResUtilResourceTypesEqual(const WCHAR *lpszResourceTypeName, HANDLE hResource)
{
    size_t len = 0;
    if (!lpszResourceTypeName || !tt_safe_wcsnlen(lpszResourceTypeName, 256, &len) || len == 0 || !hResource) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI BOOL tt_ResUtilIsResourceClassEqual(const void *prci, HANDLE hResource)
{
    if (!prci || !tt_mem_readable(prci, sizeof(DWORD) * 2) || !hResource) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI DWORD tt_ResUtilEnumResources(HANDLE hSelf, const WCHAR *lpszResTypeName, void *pResCallBack, void *pParameter)
{
    (void)pParameter;
    if (!tt_code_callable(pResCallBack)) return ERROR_INVALID_PARAMETER;
    if (lpszResTypeName) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(lpszResTypeName, 256, &len)) return ERROR_INVALID_PARAMETER;
    }
    if (!hSelf) return ERROR_CLUSTER_NODE_NOT_FOUND_;
    return ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_ResUtilEnumResourcesEx(HANDLE hCluster, HANDLE hSelf, const WCHAR *lpszResTypeName,
                                              void *pResCallBack, void *pParameter)
{
    (void)hSelf; (void)pParameter;
    if (!hCluster || !tt_code_callable(pResCallBack)) return ERROR_INVALID_PARAMETER;
    if (lpszResTypeName) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(lpszResTypeName, 256, &len)) return ERROR_INVALID_PARAMETER;
    }
    return ERROR_INVALID_HANDLE;
}

static WINAPI HANDLE tt_ResUtilGetResourceDependency(HANDLE hSelf, const WCHAR *lpszResourceType)
{
    size_t len = 0;
    if (!hSelf || !lpszResourceType || !tt_safe_wcsnlen(lpszResourceType, 256, &len) || len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return nullptr;
}

static WINAPI HANDLE tt_ResUtilGetResourceDependencyByName(HANDLE hCluster, HANDLE hSelf,
                                                           const WCHAR *lpszResourceType, BOOL bRecurse)
{
    (void)bRecurse;
    size_t len = 0;
    if (!hCluster || !hSelf || !lpszResourceType || !tt_safe_wcsnlen(lpszResourceType, 256, &len) || len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return nullptr;
}

static WINAPI HANDLE tt_ResUtilGetResourceDependencyByClass(HANDLE hCluster, HANDLE hSelf,
                                                            const void *prci, BOOL bRecurse)
{
    (void)bRecurse;
    if (!hCluster || !hSelf || !prci || !tt_mem_readable(prci, sizeof(DWORD) * 2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return nullptr;
}

static WINAPI HANDLE tt_ResUtilGetResourceNameDependency(const WCHAR *lpszResourceName, const WCHAR *lpszResourceType)
{
    size_t nlen = 0, tlen = 0;
    if (!lpszResourceName || !tt_safe_wcsnlen(lpszResourceName, 256, &nlen) || nlen == 0 ||
        !lpszResourceType || !tt_safe_wcsnlen(lpszResourceType, 256, &tlen) || tlen == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERROR_CLUSTER_NODE_NOT_FOUND_);
    return nullptr;
}

static WINAPI DWORD tt_ResUtilGetResourceDependentIPAddressProps(HANDLE hResource,
                                                                  WCHAR *pszAddress, DWORD *pcchAddress,
                                                                  WCHAR *pszSubnetMask, DWORD *pcchSubnetMask,
                                                                  WCHAR *pszNetwork, DWORD *pcchNetwork)
{
    (void)pszAddress; (void)pszSubnetMask; (void)pszNetwork;
    if (!hResource || !probe_opt_dword(pcchAddress) || !probe_opt_dword(pcchSubnetMask) || !probe_opt_dword(pcchNetwork))
        return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_ResUtilFindDependentDiskResourceDriveLetter(HANDLE hCluster, HANDLE hResource,
                                                                   WCHAR *pszDriveLetter, DWORD *pcchDriveLetter)
{
    if (!hCluster || !hResource || !pcchDriveLetter || !tt_mem_writable(pcchDriveLetter, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (*pcchDriveLetter) {
        size_t bytes = 0;
        if (!pszDriveLetter || __builtin_mul_overflow((size_t)*pcchDriveLetter, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(pszDriveLetter, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    return ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_ResUtilGetCoreClusterResources(HANDLE hCluster, HANDLE *phClusterNameResource,
                                                      HANDLE *phClusterIPAddressResource, HANDLE *phClusterQuorumResource)
{
    if (!hCluster) return ERROR_INVALID_PARAMETER;
    if ((phClusterNameResource && !tt_mem_writable(phClusterNameResource, sizeof(HANDLE))) ||
        (phClusterIPAddressResource && !tt_mem_writable(phClusterIPAddressResource, sizeof(HANDLE))) ||
        (phClusterQuorumResource && !tt_mem_writable(phClusterQuorumResource, sizeof(HANDLE))))
        return ERROR_INVALID_PARAMETER;
    if (phClusterNameResource) *phClusterNameResource = nullptr;
    if (phClusterIPAddressResource) *phClusterIPAddressResource = nullptr;
    if (phClusterQuorumResource) *phClusterQuorumResource = nullptr;
    return ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_ResUtilGetResourceName(HANDLE hResource, WCHAR *pszResourceName, DWORD *pcchResourceNameInOut)
{
    if (!hResource || !pcchResourceNameInOut || !tt_mem_writable(pcchResourceNameInOut, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (*pcchResourceNameInOut) {
        size_t bytes = 0;
        if (!pszResourceName || __builtin_mul_overflow((size_t)*pcchResourceNameInOut, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(pszResourceName, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    return ERROR_INVALID_HANDLE;
}

TT_EXPORTS("resutils", resutils,
    TT_X(ClusWorkerCheckTerminate), TT_X(ClusWorkerCreate), TT_X(ClusWorkerStart), TT_X(ClusWorkerTerminate),
    TT_X(ResUtilAddUnknownProperties), TT_X(ResUtilCreateDirectoryTree), TT_X(ResUtilDupParameterBlock),
    TT_X(ResUtilDupString), TT_X(ResUtilEnumPrivateProperties), TT_X(ResUtilEnumProperties),
    TT_X(ResUtilEnumResources), TT_X(ResUtilEnumResourcesEx), TT_X(ResUtilExpandEnvironmentStrings),
    TT_X(ResUtilFindBinaryProperty), TT_X(ResUtilFindDependentDiskResourceDriveLetter),
    TT_X(ResUtilFindDwordProperty), TT_X(ResUtilFindExpandSzProperty), TT_X(ResUtilFindExpandedSzProperty),
    TT_X(ResUtilFindLongProperty), TT_X(ResUtilFindMultiSzProperty), TT_X(ResUtilFindSzProperty),
    TT_X(ResUtilFreeEnvironment), TT_X(ResUtilFreeParameterBlock), TT_X(ResUtilGetAllProperties),
    TT_X(ResUtilGetBinaryProperty), TT_X(ResUtilGetBinaryValue), TT_X(ResUtilGetCoreClusterResources),
    TT_X(ResUtilGetDwordProperty), TT_X(ResUtilGetDwordValue), TT_X(ResUtilGetEnvironmentWithNetName),
    TT_X(ResUtilGetMultiSzProperty), TT_X(ResUtilGetPrivateProperties), TT_X(ResUtilGetProperties),
    TT_X(ResUtilGetPropertiesToParameterBlock), TT_X(ResUtilGetProperty), TT_X(ResUtilGetPropertyFormats),
    TT_X(ResUtilGetPropertySize), TT_X(ResUtilGetResourceDependency), TT_X(ResUtilGetResourceDependencyByClass),
    TT_X(ResUtilGetResourceDependencyByName), TT_X(ResUtilGetResourceDependentIPAddressProps),
    TT_X(ResUtilGetResourceName), TT_X(ResUtilGetResourceNameDependency), TT_X(ResUtilGetSzProperty),
    TT_X(ResUtilGetSzValue), TT_X(ResUtilIsPathValid), TT_X(ResUtilIsResourceClassEqual),
    TT_X(ResUtilPropertyListFromParameterBlock), TT_X(ResUtilResourceTypesEqual), TT_X(ResUtilResourcesEqual),
    TT_X(ResUtilSetBinaryValue), TT_X(ResUtilSetDwordValue), TT_X(ResUtilSetExpandSzValue),
    TT_X(ResUtilSetMultiSzValue), TT_X(ResUtilSetPrivatePropertyList), TT_X(ResUtilSetPropertyParameterBlock),
    TT_X(ResUtilSetPropertyParameterBlockEx), TT_X(ResUtilSetPropertyTable), TT_X(ResUtilSetPropertyTableEx),
    TT_X(ResUtilSetResourceServiceEnvironment), TT_X(ResUtilSetResourceServiceStartParameters),
    TT_X(ResUtilSetSzValue), TT_X(ResUtilSetUnknownProperties), TT_X(ResUtilStartResourceService),
    TT_X(ResUtilStopResourceService), TT_X(ResUtilStopService), TT_X(ResUtilTerminateServiceProcessFromResDll),
    TT_X(ResUtilVerifyPrivatePropertyList), TT_X(ResUtilVerifyPropertyTable),
    TT_X(ResUtilVerifyResourceService), TT_X(ResUtilVerifyService))
