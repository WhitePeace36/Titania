/*
 * ntdll_rtl_str_ext.cpp: ntdll Wave 5 non-syscall Rtl* Path, String, NLS, BootStatus,
 * and utility exports (23 exports; paired with RtlUnicodeStringToCountedOemString in
 * ntdll_nls_ext.cpp and RtlEnumerateGenericTableLikeADirectory in rtl_tree.cpp for all 25).
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include "fingerprint.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {

constexpr NTSTATUS ST_SUCCESS                 = 0;
constexpr NTSTATUS ST_UNSUCCESSFUL            = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_ACCESS_VIOLATION        = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE          = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER       = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_SUCH_FILE            = (NTSTATUS)0xC000000F;
constexpr NTSTATUS ST_NO_MEMORY               = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL        = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_NAME_INVALID     = (NTSTATUS)0xC0000033;
constexpr NTSTATUS ST_OBJECT_PATH_NOT_FOUND   = (NTSTATUS)0xC000003A;
constexpr NTSTATUS ST_NOT_A_DIRECTORY         = (NTSTATUS)0xC0000103;
constexpr NTSTATUS ST_BUFFER_OVERFLOW         = (NTSTATUS)0x80000005;
constexpr NTSTATUS ST_NAME_TOO_LONG           = (NTSTATUS)0xC0000106;
constexpr NTSTATUS ST_INVALID_COMPUTER_NAME   = (NTSTATUS)0xC0000122;

struct RTL_BUFFER_ {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
};
static_assert(sizeof(RTL_BUFFER_) == (TT_64 ? 48 : 24), "RTL_BUFFER layout");

struct RTL_UNICODE_STRING_BUFFER_ {
    UNICODE_STRING String;
    RTL_BUFFER_ ByteBuffer;
    WCHAR MinimumStaticBufferForTerminalNul;
};
static_assert(sizeof(RTL_UNICODE_STRING_BUFFER_) == (TT_64 ? 72 : 36), "RTL_UNICODE_STRING_BUFFER layout");
static_assert(offsetof(RTL_UNICODE_STRING_BUFFER_, ByteBuffer) == (TT_64 ? 16 : 8), "RTL_UNICODE_STRING_BUFFER ByteBuffer offset");

struct GENERATE_NAME_CONTEXT_ {
    USHORT Checksum;
    BOOLEAN CheckSumInserted;
    UCHAR NameLength;
    WCHAR NameBuffer[8];
    ULONG ExtensionLength;
    WCHAR ExtensionBuffer[4];
    ULONG LastIndexValue;
};
static_assert(sizeof(GENERATE_NAME_CONTEXT_) == 36, "GENERATE_NAME_CONTEXT layout");
static_assert(offsetof(GENERATE_NAME_CONTEXT_, NameBuffer) == 4 &&
              offsetof(GENERATE_NAME_CONTEXT_, ExtensionLength) == 20 &&
              offsetof(GENERATE_NAME_CONTEXT_, ExtensionBuffer) == 24 &&
              offsetof(GENERATE_NAME_CONTEXT_, LastIndexValue) == 32, "GENERATE_NAME_CONTEXT offsets");

struct TIME_FIELDS_ {
    SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday;
};
static_assert(sizeof(TIME_FIELDS_) == 16, "TIME_FIELDS layout");

inline bool is_sep_any(WCHAR c) { return c == '\\' || c == '/'; }
inline WCHAR ascii_up(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c; }

static bool wstr_ieq_prefix(const WCHAR *s, size_t slen, const char *prefix)
{
    size_t plen = strlen(prefix);
    if (slen < plen) return false;
    for (size_t i = 0; i < plen; i++) {
        WCHAR a = ascii_up(s[i]);
        WCHAR b = (WCHAR)ascii_up((WCHAR)(unsigned char)prefix[i]);
        if (a != b) return false;
    }
    return true;
}

static bool probe_ustr_val_read(const UNICODE_STRING &raw, std::u16string &out, NTSTATUS *st)
{
    out.clear();
    if ((raw.Length & 1u) || raw.Length > raw.MaximumLength) {
        *st = ST_INVALID_PARAMETER;
        return false;
    }
    if (raw.Length == 0) return true;
    if (!raw.Buffer) { *st = ST_INVALID_PARAMETER; return false; }
    if (!tt_probe_read_range(raw.Buffer, raw.Length, st)) return false;
    size_t n = raw.Length / sizeof(WCHAR);
    if (!tt_probe_try_resize_str(out, n)) { *st = ST_NO_MEMORY; return false; }
    if (!tt_probe_peek_copy(&out[0], raw.Buffer, raw.Length)) {
        out.clear();
        *st = ST_ACCESS_VIOLATION;
        return false;
    }
    return true;
}

static bool probe_ustr_read(const UNICODE_STRING *us, std::u16string &out, NTSTATUS *st)
{
    out.clear();
    if (!us) { *st = ST_INVALID_PARAMETER; return false; }
    UNICODE_STRING raw = {};
    if (!tt_probe_read_range(us, sizeof(*us), st)) return false;
    if (!tt_probe_peek_copy(&raw, us, sizeof(raw))) { *st = ST_ACCESS_VIOLATION; return false; }
    return probe_ustr_val_read(raw, out, st);
}

static inline WCHAR upcase_w(WCHAR c)
{
    return tt_upcase16(c);
}

/* ================================================================== Boot Status Data (BSD) */

constexpr int BSD_CUSTOM_KIND = 0x42534431; /* 'BSD1' */
constexpr size_t BSD_FILE_SIZE = 2048;

struct bsd_item_desc {
    size_t offset;
    ULONG size;
};

/* Windows RTL_BSD_ITEM_TYPE offsets/sizes inside bootstat.dat */
static const bsd_item_desc kBsdItems[] = {
    { 0,   4  }, /* 0: RtlBsdItemVersionNumber */
    { 4,   4  }, /* 1: RtlBsdItemProductType */
    { 8,   1  }, /* 2: RtlBsdItemAabEnabled */
    { 9,   1  }, /* 3: RtlBsdItemAabTimeout */
    { 10,  1  }, /* 4: RtlBsdItemBootGood */
    { 11,  1  }, /* 5: RtlBsdItemBootShutdown */
    { 12,  1  }, /* 6: RtlBsdItemSleepInProgress */
    { 16,  64 }, /* 7: RtlBsdItemPowerTransition */
    { 80,  1  }, /* 8: RtlBsdItemBootAttemptCount */
    { 81,  1  }, /* 9: RtlBsdItemBootCheckpoint */
    { 82,  1  }, /* 10: RtlBsdItemBootId */
    { 84,  4  }, /* 11: RtlBsdItemShutdownBootId */
    { 88,  4  }, /* 12: RtlBsdItemReportedAbnormalShutdownBootId */
    { 92,  4  }, /* 13: RtlBsdItemErrorInfo */
    { 96,  4  }, /* 14: RtlBsdItemPowerButtonPressInfo */
    { 100, 4  }, /* 15: RtlBsdItemChecksum */
    { 104, 8  }, /* 16: RtlBsdPowerTransitionExtension */
    { 112, 4  }, /* 17: RtlBsdItemFeatureConfigurationState */
};
constexpr ULONG kBsdItemCount = (ULONG)(sizeof(kBsdItems) / sizeof(kBsdItems[0]));

struct bsd_handle_state {
    std::string unix_path;
};

static pthread_mutex_t g_bsd_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_bsd_io_lock = PTHREAD_MUTEX_INITIALIZER; /* acquired BEFORE g_bsd_lock */
static BYTE g_bsd_data[BSD_FILE_SIZE];
static bool g_bsd_inited = false;
static uint64_t g_bsd_gen = 0;         /* protected by g_bsd_lock; bumped on mutations */
static uint64_t g_bsd_written_gen = 0; /* protected by g_bsd_io_lock; last gen flushed to default path */
static void *g_unicode_callouts = nullptr;
static ULONG g_atom_pkg_tag = 0;

static void bsd_init_defaults_locked()
{
    if (g_bsd_inited) return;
    memset(g_bsd_data, 0, sizeof(g_bsd_data));
    ULONG ver = 2;          /* BSD version */
    ULONG prod = 1;         /* NtProductWinNt */
    memcpy(g_bsd_data + 0, &ver, 4);
    memcpy(g_bsd_data + 4, &prod, 4);
    g_bsd_data[8]  = 0;     /* AabEnabled */
    g_bsd_data[9]  = 30;    /* AabTimeout */
    g_bsd_data[10] = 1;     /* BootGood */
    g_bsd_data[11] = 1;     /* BootShutdown */
    g_bsd_data[12] = 0;     /* SleepInProgress */
    g_bsd_inited = true;
}

static std::string bsd_default_unix_path()
{
    char *u = tt_win_to_unix("C:\\Windows\\bootstat.dat");
    if (!u) return std::string();
    std::string s(u);
    free(u);
    return s;
}

static size_t bsd_read_file_io_locked(const std::string &path, BYTE *out, size_t max_len)
{
    if (path.empty()) return 0;
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return 0; }
    { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
    size_t got = 0;
    while (got < max_len) {
        ssize_t r = read(fd, out + got, max_len - got);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    return got;
}

static void bsd_write_file_io_locked(const std::string &path, const BYTE *data, size_t len)
{
    if (path.empty()) return;
    int fd;
    do { fd = open(path.c_str(), O_WRONLY | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return; }
    { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
    size_t written = 0;
    while (written < len) {
        ssize_t r = write(fd, data + written, len - written);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        written += (size_t)r;
    }
    if (written == len) {
        int tr;
        do { tr = ftruncate(fd, (off_t)len); } while (tr < 0 && errno == EINTR);
        (void)tr;
    }   /* (cut last: a full disk or a kill leaves no empty file) */
    close(fd);
}

/* Serialize bootstat.dat writes via g_bsd_io_lock (acquired BEFORE g_bsd_lock), skipping superseded flushes. */
static void bsd_flush_file(const std::string &path, uint64_t target_gen, bool is_default)
{
    if (path.empty()) return;
    tt::SysvScopedLock iolk(g_bsd_io_lock);
    if (is_default && target_gen != 0 && target_gen < g_bsd_written_gen) return;
    BYTE snap[BSD_FILE_SIZE];
    uint64_t cur_gen = 0;
    {
        tt::SysvScopedLock lk(g_bsd_lock);
        bsd_init_defaults_locked();
        memcpy(snap, g_bsd_data, sizeof(snap));
        cur_gen = g_bsd_gen;
    }
    if (is_default && target_gen != 0 && cur_gen < g_bsd_written_gen) return;
    bsd_write_file_io_locked(path, snap, sizeof(snap));
    if (is_default && cur_gen > g_bsd_written_gen) g_bsd_written_gen = cur_gen;
}

static void bsd_destroy(void *p)
{
    delete static_cast<bsd_handle_state *>(p);
}

/* Convert NT/DOS path UNICODE_STRING snapshot to UTF-8 DOS path suitable for tt_win_to_unix */
static bool nt_or_dos_to_utf8(const std::u16string &u, std::string &out)
{
    size_t n = u.size();
    const WCHAR *s = reinterpret_cast<const WCHAR *>(u.data());
    std::vector<WCHAR> tmp;
    if (!tt::try_vec_grow(tmp, n + 12)) return false;
    if (wstr_ieq_prefix(s, n, "\\??\\")) {
        tmp.assign(s + 4, s + n);
    } else if (wstr_ieq_prefix(s, n, "\\Global??\\")) {
        tmp.assign(s + 10, s + n);
    } else if (wstr_ieq_prefix(s, n, "\\DosDevices\\")) {
        tmp.assign(s + 12, s + n);
    } else if (wstr_ieq_prefix(s, n, "\\SystemRoot\\")) {
        const WCHAR sr[] = { 'C', ':', '\\', 'W', 'i', 'n', 'd', 'o', 'w', 's', '\\' };
        tmp.assign(sr, sr + 11);
        tmp.insert(tmp.end(), s + 12, s + n);
    } else {
        tmp.assign(s, s + n);
    }
    tmp.push_back(0);
    char *utf8 = tt_w2u(tmp.data(), -1);
    if (!utf8) return false;
    size_t ulen = strlen(utf8);
    if (!tt_probe_try_resize_str(out, ulen)) { free(utf8); return false; }
    if (ulen) memcpy(&out[0], utf8, ulen);
    free(utf8);
    return true;
}

} // namespace

/* ================================================================== Dynamic Buffer & Path helpers */

static WINAPI NTSTATUS tt_RtlpEnsureBufferSize(ULONG flags, RTL_BUFFER_ *buf, SIZE_T req_size)
{
    NTSTATUS st = ST_SUCCESS;
    if (flags & ~1u /* RTL_ENSURE_BUFFER_SIZE_NO_COPY */) return ST_INVALID_PARAMETER;
    if (!buf) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(buf, sizeof(*buf), &st)) return st;
    RTL_BUFFER_ b = {};
    if (!tt_peek_copy(&b, buf, sizeof(b))) return ST_ACCESS_VIOLATION;
    if (req_size <= b.Size) {
        if (req_size > 0) {
            if (!b.Buffer) return ST_INVALID_PARAMETER;
            if (!tt_probe_write_range(b.Buffer, req_size, &st)) return st;
        }
        return ST_SUCCESS;
    }
    if (b.StaticBuffer && req_size <= b.StaticSize) {
        if (!tt_probe_write_range(b.StaticBuffer, req_size, &st)) return st;
        BYTE *old_buf = nullptr;
        if (b.Buffer != b.StaticBuffer) {
            if (!(flags & 1u) && b.Buffer && b.Size) {
                if (!tt_probe_read_range(b.Buffer, b.Size, &st)) return st;
                BYTE chunk[4096];
                uintptr_t d_addr = (uintptr_t)b.StaticBuffer, s_addr = (uintptr_t)b.Buffer;
                if (d_addr > s_addr && d_addr - s_addr < b.Size) {
                    SIZE_T rem = b.Size;
                    while (rem > 0) {
                        SIZE_T n = rem < sizeof(chunk) ? rem : sizeof(chunk);
                        rem -= n;
                        if (!tt_peek_copy(chunk, b.Buffer + rem, n) || !tt_poke_copy(b.StaticBuffer + rem, chunk, n))
                            return ST_ACCESS_VIOLATION;
                    }
                } else {
                    for (SIZE_T off = 0; off < b.Size; ) {
                        SIZE_T n = (b.Size - off) < sizeof(chunk) ? (b.Size - off) : sizeof(chunk);
                        if (!tt_peek_copy(chunk, b.Buffer + off, n) || !tt_poke_copy(b.StaticBuffer + off, chunk, n))
                            return ST_ACCESS_VIOLATION;
                        off += n;
                    }
                }
            }
            old_buf = b.Buffer;
            b.Buffer = b.StaticBuffer;
        }
        b.Size = req_size;
        b.ReservedForAllocatedSize = b.StaticSize;
        if (!tt_poke_copy(buf, &b, sizeof(b))) return ST_ACCESS_VIOLATION;
        if (old_buf) tt_heap_free(old_buf);
        return ST_SUCCESS;
    }
    if (req_size > (SIZE_T)PTRDIFF_MAX) return ST_NO_MEMORY;
    BYTE *nb = (BYTE *)tt_heap_alloc(req_size, false);
    if (!nb) return ST_NO_MEMORY;
    if (!(flags & 1u) && b.Buffer && b.Size) {
        SIZE_T copy_len = b.Size < req_size ? b.Size : req_size;
        if (!tt_probe_read_range(b.Buffer, copy_len, &st)) {
            tt_heap_free(nb);
            return st;
        }
        if (!tt_peek_copy(nb, b.Buffer, copy_len)) {
            tt_heap_free(nb);
            return ST_ACCESS_VIOLATION;
        }
    }
    BYTE *old_buf = (b.Buffer && b.Buffer != b.StaticBuffer) ? b.Buffer : nullptr;
    b.Buffer = nb;
    b.Size = req_size;
    b.ReservedForAllocatedSize = req_size;
    if (!tt_poke_copy(buf, &b, sizeof(b))) {
        tt_heap_free(nb);
        return ST_ACCESS_VIOLATION;
    }
    if (old_buf) tt_heap_free(old_buf);
    return ST_SUCCESS;
}

static NTSTATUS multi_append_ustr_buf_impl(RTL_UNICODE_STRING_BUFFER_ *dst,
    ULONG count, const UNICODE_STRING *srcs, bool probe_srcs)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dst) return ST_INVALID_PARAMETER;
    RTL_UNICODE_STRING_BUFFER_ d = {};
    if (!tt_probe_read_val(dst, &d, &st)) return st;
    if (!tt_probe_write_range(dst, sizeof(*dst), &st)) return st;
    if ((d.String.Length & 1u) || d.String.Length > d.String.MaximumLength ||
        (d.String.Length > 0 && !d.String.Buffer))
        return ST_INVALID_PARAMETER;
    if (d.String.Length > 0 && !tt_probe_read_range(d.String.Buffer, d.String.Length, &st))
        return st;
    if (count == 0) return ST_SUCCESS;
    if (!srcs) return ST_INVALID_PARAMETER;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(UNICODE_STRING), &arr_bytes))
        return ST_INVALID_PARAMETER;
    if (probe_srcs && !tt_probe_read_range(srcs, arr_bytes, &st)) return st;
    if (!tt::try_alloc_probe(arr_bytes)) return ST_NO_MEMORY;
    std::vector<UNICODE_STRING> snap;
    snap.resize(count);
    if (!tt_peek_copy(snap.data(), srcs, arr_bytes)) return ST_ACCESS_VIOLATION;
    SIZE_T total = d.String.Length;
    for (ULONG i = 0; i < count; i++) {
        if ((snap[i].Length & 1u) || snap[i].Length > snap[i].MaximumLength)
            return ST_INVALID_PARAMETER;
        if (snap[i].Length > 0) {
            if (!snap[i].Buffer) return ST_INVALID_PARAMETER;
            if (probe_srcs && !tt_probe_read_range(snap[i].Buffer, snap[i].Length, &st)) return st;
        }
        if (total + snap[i].Length > 0xFFFCu) return ST_NAME_TOO_LONG;
        total += snap[i].Length;
    }
    /* Copy source payloads first in case any source aliases dst->String.Buffer */
    SIZE_T add_bytes = total - d.String.Length;
    std::vector<BYTE> payload;
    if (add_bytes > 0) {
        if (!tt::try_alloc_probe(add_bytes)) return ST_NO_MEMORY;
        payload.resize(add_bytes);
        SIZE_T off = 0;
        for (ULONG i = 0; i < count; i++) {
            if (snap[i].Length > 0) {
                if (!tt_peek_copy(payload.data() + off, snap[i].Buffer, snap[i].Length))
                    return ST_ACCESS_VIOLATION;
                off += snap[i].Length;
            }
        }
    }
    SIZE_T orig_len = d.String.Length;
    std::vector<BYTE> orig;
    bool copy_orig = (orig_len > 0 && d.String.Buffer != (WCHAR *)d.ByteBuffer.Buffer);
    if (copy_orig) {
        if (!tt::try_alloc_probe(orig_len)) return ST_NO_MEMORY;
        orig.resize(orig_len);
        if (!tt_peek_copy(orig.data(), d.String.Buffer, orig_len)) return ST_ACCESS_VIOLATION;
        st = tt_RtlpEnsureBufferSize(1u /* NO_COPY */, &dst->ByteBuffer, total + sizeof(WCHAR));
        if (st != ST_SUCCESS) return st;
    } else {
        st = tt_RtlpEnsureBufferSize(0, &dst->ByteBuffer, total + sizeof(WCHAR));
        if (st != ST_SUCCESS) return st;
    }
    RTL_BUFFER_ bb = {};
    if (!tt_peek_copy(&bb, &dst->ByteBuffer, sizeof(bb))) return ST_ACCESS_VIOLATION;
    BYTE *out = bb.Buffer;
    SIZE_T cap = bb.Size;
    if (!out || cap < total + sizeof(WCHAR)) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out, total + sizeof(WCHAR), &st)) return st;
    if (copy_orig && !tt_poke_copy(out, orig.data(), orig_len)) return ST_ACCESS_VIOLATION;
    if (!payload.empty() && !tt_poke_copy(out + orig_len, payload.data(), payload.size()))
        return ST_ACCESS_VIOLATION;
    WCHAR nul = 0;
    if (!tt_poke_copy(out + total, &nul, sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
    UNICODE_STRING new_str = {};
    new_str.Buffer = (WCHAR *)out;
    new_str.Length = (USHORT)total;
    new_str.MaximumLength = (USHORT)(cap > 0xFFFEu ? 0xFFFEu : cap);
    if (!tt_poke_copy(&dst->String, &new_str, sizeof(new_str))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlMultiAppendUnicodeStringBuffer(RTL_UNICODE_STRING_BUFFER_ *dst,
    ULONG count, const UNICODE_STRING *srcs)
{
    return multi_append_ustr_buf_impl(dst, count, srcs, true);
}

static WINAPI NTSTATUS tt_RtlAppendPathElement(ULONG flags, RTL_UNICODE_STRING_BUFFER_ *path,
    const UNICODE_STRING *elem)
{
    NTSTATUS st = ST_SUCCESS;
    if (flags & ~3u) return ST_INVALID_PARAMETER;
    if (!path || !elem) return ST_INVALID_PARAMETER;
    RTL_UNICODE_STRING_BUFFER_ pb = {};
    if (!tt_probe_read_val(path, &pb, &st)) return st;
    std::u16string es;
    if (!probe_ustr_read(elem, es, &st)) return st;
    if (es.empty()) return ST_SUCCESS;
    auto is_sep = [flags](WCHAR c) -> bool {
        return c == '\\' || (!(flags & 1u) && c == '/');
    };
    bool has_base = pb.String.Length >= sizeof(WCHAR) && pb.String.Buffer != nullptr;
    bool base_ends_sep = false;
    if (has_base) {
        WCHAR last_ch = 0;
        const WCHAR *last_ptr = pb.String.Buffer + (pb.String.Length / sizeof(WCHAR) - 1);
        if (!tt_probe_read_range(last_ptr, sizeof(last_ch), &st))
            return st;
        if (!tt_probe_peek_copy(&last_ch, last_ptr, sizeof(last_ch)))
            return ST_ACCESS_VIOLATION;
        base_ends_sep = is_sep(last_ch);
    }
    bool elem_starts_sep = is_sep((WCHAR)es[0]);
    size_t off = (has_base && base_ends_sep && elem_starts_sep) ? 1u : 0u;
    if (off >= es.size()) return ST_SUCCESS;
    UNICODE_STRING e = {};
    e.Length = (USHORT)((es.size() - off) * sizeof(WCHAR));
    e.MaximumLength = e.Length;
    e.Buffer = reinterpret_cast<WCHAR *>(es.data() + off);
    if (has_base && !base_ends_sep && !elem_starts_sep) {
        WCHAR sep_ch = '\\';
        UNICODE_STRING parts[2];
        parts[0].Length = sizeof(WCHAR);
        parts[0].MaximumLength = sizeof(WCHAR);
        parts[0].Buffer = &sep_ch;
        parts[1] = e;
        return multi_append_ustr_buf_impl(path, 2, parts, false);
    }
    return multi_append_ustr_buf_impl(path, 1, &e, false);
}

static WINAPI NTSTATUS tt_RtlGetLengthWithoutTrailingPathSeperators(ULONG flags,
    const UNICODE_STRING *path, ULONG *out_chars)
{
    NTSTATUS st = ST_SUCCESS;
    if (out_chars && !tt_probe_write_val(out_chars, (ULONG)0, &st)) return st;
    if (flags != 0 || !path || !out_chars) return ST_INVALID_PARAMETER;
    std::u16string u;
    if (!probe_ustr_read(path, u, &st)) return st;
    ULONG n = (ULONG)u.size();
    while (n > 0 && is_sep_any((WCHAR)u[n - 1])) n--;
    *out_chars = n;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetLengthWithoutLastFullDosOrNtPathElement(ULONG flags,
    const UNICODE_STRING *path, ULONG *out_chars)
{
    NTSTATUS st = ST_SUCCESS;
    if (out_chars && !tt_probe_write_val(out_chars, (ULONG)0, &st)) return st;
    if (flags != 0 || !path || !out_chars) return ST_INVALID_PARAMETER;
    std::u16string u;
    if (!probe_ustr_read(path, u, &st)) return st;
    ULONG n = (ULONG)u.size();
    if (n == 0) { *out_chars = 0; return ST_SUCCESS; }
    /* Win11 26100 (ReactOS apitest): only a full DOS or an NT path has elements to drop; what can not go is its root
     * -- "C:\", "\\?\" before "X:\", "\\server\share", an NT path's first element ("\SystemRoot") -- and nothing
     * beyond the root gives 0. The result keeps one separator after what is left ("C://test" is 3, "\??\UNC\x" 8). */
    const WCHAR *b = reinterpret_cast<const WCHAR *>(u.data());
    auto at = [&](ULONG i) { return i < n ? b[i] : (WCHAR)0; };
    ULONG root;
    if (n >= 2 && b[1] == ':') {
        if (!is_sep_any(at(2))) return ST_INVALID_PARAMETER;   /* "C:", "C:x": relative to a drive */
        root = 3;
    } else if (!is_sep_any(b[0])) {
        return ST_INVALID_PARAMETER;                             /* relative: "xyz", "CON", ":" */
    } else if (!is_sep_any(at(1))) {
        for (root = 1; root < n && !is_sep_any(b[root]); root++) {}
    } else if ((at(2) == '?' || at(2) == '.') && is_sep_any(at(3))) {
        if (at(5) != ':' || !is_sep_any(at(6))) return ST_INVALID_PARAMETER;   /* "\\?\CC", "\\?\C:" */
        root = 4;
    } else {
        root = 2;
        for (int part = 0; part < 2; part++) {
            while (root < n && is_sep_any(b[root])) root++;
            while (root < n && !is_sep_any(b[root])) root++;
        }
    }
    while (n > 0 && is_sep_any(b[n - 1])) n--;
    if (n <= root) { *out_chars = 0; return ST_SUCCESS; }
    while (n > 0 && !is_sep_any(b[n - 1])) n--;
    while (n > 0 && is_sep_any(b[n - 1])) n--;
    *out_chars = n + 1;
    return ST_SUCCESS;
}

typedef NTSTATUS (WINAPI *rtl_len_fn_t)(ULONG flags, const UNICODE_STRING *str, ULONG *len_chars);

static WINAPI NTSTATUS tt_RtlpApplyLengthFunction(ULONG flags, ULONG struct_size,
    void *str_or_buf, rtl_len_fn_t fn)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str_or_buf || !fn) return ST_INVALID_PARAMETER;
    if (struct_size != sizeof(UNICODE_STRING) && struct_size != sizeof(RTL_UNICODE_STRING_BUFFER_))
        return ST_INVALID_PARAMETER;
    if (!tt_code_callable((const void *)fn)) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(str_or_buf, struct_size, &st)) return st;
    UNICODE_STRING *us = (UNICODE_STRING *)str_or_buf;
    tt::GuestScratch<ULONG> new_chars;
    if (!new_chars.ptr) return ST_NO_MEMORY;
    *new_chars.ptr = 0;
    tt::UnwindUndo undo_nc(new_chars.heap ? (void *)new_chars.ptr : nullptr, tt_heap_free);
    {
        tt::AppCall app;
        st = fn(flags, us, new_chars.ptr);
    }
    undo_nc.end();
    if (st != ST_SUCCESS) return st;
    ULONG nc = 0;
    if (!tt_peek_copy(&nc, new_chars.ptr, sizeof nc)) return ST_ACCESS_VIOLATION;
    if (nc > 0x7FFFu) return ST_NAME_TOO_LONG;
    UNICODE_STRING us_snap = {};
    if (!tt_peek_copy(&us_snap, us, sizeof us_snap)) return ST_ACCESS_VIOLATION;
    USHORT new_bytes = (USHORT)(nc * sizeof(WCHAR));
    if (new_bytes > us_snap.MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_val(&us->Length, new_bytes, &st)) return st;
    if (us_snap.Buffer && (SIZE_T)new_bytes + sizeof(WCHAR) <= us_snap.MaximumLength) {
        if (!tt_probe_write_val(us_snap.Buffer + nc, (WCHAR)0, &st)) return st;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlNtPathNameToDosPathName(ULONG flags, RTL_UNICODE_STRING_BUFFER_ *path,
    ULONG *disposition, WCHAR **file_part)
{
    NTSTATUS st = ST_SUCCESS;
    if (disposition && !tt_probe_write_val(disposition, (ULONG)0, &st)) return st;
    if (file_part && !tt_probe_write_val(file_part, (WCHAR *)nullptr, &st)) return st;
    if (flags != 0 || !path) return ST_INVALID_PARAMETER;
    RTL_UNICODE_STRING_BUFFER_ pb = {};
    if (!tt_probe_read_val(path, &pb, &st)) return st;
    if (!tt_probe_write_range(path, sizeof(*path), &st)) return st;
    std::u16string u;
    if (!probe_ustr_val_read(pb.String, u, &st)) return st;

    const WCHAR *s = reinterpret_cast<const WCHAR *>(u.data());
    size_t n = u.size();
    std::u16string res;
    if (!tt::try_str_reserve(res, n + 12)) return ST_NO_MEMORY;
    ULONG disp = 4; /* RTL_NT_PATH_NAME_TO_DOS_PATH_NAME_ALREADY_DOS */

    if (wstr_ieq_prefix(s, n, "\\??\\UNC\\")) {
        res.push_back('\\'); res.push_back('\\');
        res.append(s + 8, s + n);
        disp = 2; /* UNC */
    } else if (wstr_ieq_prefix(s, n, "\\Global??\\UNC\\")) {
        res.push_back('\\'); res.push_back('\\');
        res.append(s + 14, s + n);
        disp = 2; /* UNC */
    } else if (wstr_ieq_prefix(s, n, "\\Device\\Mup\\")) {
        res.push_back('\\'); res.push_back('\\');
        res.append(s + 12, s + n);
        disp = 2; /* UNC */
    } else if (wstr_ieq_prefix(s, n, "\\Device\\LanmanRedirector\\")) {
        res.push_back('\\'); res.push_back('\\');
        res.append(s + 25, s + n);
        disp = 2; /* UNC */
    } else if (wstr_ieq_prefix(s, n, "\\??\\")) {
        res.assign(s + 4, s + n);
        disp = (res.size() >= 2 && res[1] == ':') ? 3u : 1u;
    } else if (wstr_ieq_prefix(s, n, "\\Global??\\")) {
        res.assign(s + 10, s + n);
        disp = (res.size() >= 2 && res[1] == ':') ? 3u : 1u;
    } else if (wstr_ieq_prefix(s, n, "\\DosDevices\\")) {
        res.assign(s + 12, s + n);
        disp = (res.size() >= 2 && res[1] == ':') ? 3u : 1u;
    } else if (wstr_ieq_prefix(s, n, "\\Device\\HarddiskVolume")) {
        size_t pos = 22, end = pos;
        while (end < n && s[end] != u'\\') end++;
        char letter = tt_fp::nt_volume_letter((const char16_t *)s + pos, end - pos);
        if (letter) {
            res.push_back((char16_t)letter); res.push_back(':');
            if (end < n) res.append(s + end, s + n);
            else res.push_back('\\');
            disp = 3; /* DRIVE */
        } else {
            res.assign(s, s + n);
            disp = 4; /* ALREADY_DOS */
        }
    } else if (wstr_ieq_prefix(s, n, "\\SystemRoot\\")) {
        const WCHAR sr[] = { 'C', ':', '\\', 'W', 'i', 'n', 'd', 'o', 'w', 's', '\\' };
        res.assign(sr, sr + 11);
        res.append(s + 12, s + n);
        disp = 3; /* DRIVE */
    } else {
        res.assign(s, s + n);
        disp = 4; /* ALREADY_DOS */
    }

    SIZE_T out_bytes = res.size() * sizeof(WCHAR);
    if (out_bytes > 0xFFFCu) return ST_NAME_TOO_LONG;
    st = tt_RtlpEnsureBufferSize(1u /* NO_COPY */, &path->ByteBuffer, out_bytes + sizeof(WCHAR));
    if (st != ST_SUCCESS) return st;
    WCHAR *out = (WCHAR *)path->ByteBuffer.Buffer;
    if (out_bytes) memcpy(out, res.data(), out_bytes);
    out[res.size()] = 0;
    path->String.Buffer = out;
    path->String.Length = (USHORT)out_bytes;
    SIZE_T cap = path->ByteBuffer.Size;
    path->String.MaximumLength = (USHORT)(cap > 0xFFFEu ? 0xFFFEu : cap);
    if (disposition) *disposition = disp;
    if (file_part) {
        WCHAR *fp = nullptr;
        for (size_t i = res.size(); i > 0; i--) {
            if (is_sep_any(out[i - 1])) {
                if (i < res.size()) fp = out + i;
                break;
            }
        }
        *file_part = fp;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDosSearchPath_Ustr(ULONG flags, const UNICODE_STRING *path_str,
    const UNICODE_STRING *file_str, const UNICODE_STRING *ext_str,
    UNICODE_STRING *caller_buf, UNICODE_STRING *dyn_str,
    const UNICODE_STRING **full_name_out, SIZE_T *file_part_size, SIZE_T *len_needed)
{
    NTSTATUS st = ST_SUCCESS;
    if (full_name_out && !tt_probe_write_val(full_name_out, (const UNICODE_STRING *)nullptr, &st)) return st;
    if (file_part_size && !tt_probe_write_val(file_part_size, (SIZE_T)0, &st)) return st;
    if (len_needed && !tt_probe_write_val(len_needed, (SIZE_T)0, &st)) return st;
    if (flags & ~0x0Fu) return ST_INVALID_PARAMETER;
    if (!path_str || !file_str) return ST_INVALID_PARAMETER;
    if (!caller_buf && !dyn_str && !len_needed) return ST_INVALID_PARAMETER;
    std::u16string pu, fu, eu;
    if (!probe_ustr_read(path_str, pu, &st)) return st;
    if (!probe_ustr_read(file_str, fu, &st)) return st;
    if (ext_str && !probe_ustr_read(ext_str, eu, &st)) return st;
    UNICODE_STRING cb_snap = {};
    if (caller_buf) {
        if (!tt_probe_write_range(caller_buf, sizeof(*caller_buf), &st)) return st;
        if (!tt_peek_copy(&cb_snap, caller_buf, sizeof cb_snap)) return ST_ACCESS_VIOLATION;
    }
    if (dyn_str && !tt_probe_write_range(dyn_str, sizeof(*dyn_str), &st)) return st;

    const WCHAR *p_cstr = pu.empty() ? nullptr : reinterpret_cast<const WCHAR *>(pu.c_str());
    const WCHAR *f_cstr = reinterpret_cast<const WCHAR *>(fu.c_str());
    const WCHAR *e_cstr = eu.empty() ? nullptr : reinterpret_cast<const WCHAR *>(eu.c_str());

    typedef DWORD (WINAPI *spw_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static void *spw_slot_;
    auto pSearchPathW = (spw_t)tt_cached_builtin(&spw_slot_, "kernel32", "SearchPathW");
    if (!pSearchPathW) return ST_NO_SUCH_FILE;

    DWORD saved_err = tt_get_last_error();
    std::vector<WCHAR> tmp;
    if (!tt::try_vec_grow(tmp, 512)) { tt_set_last_error(saved_err); return ST_NO_MEMORY; }
    tmp.assign(512, 0);
    WCHAR *fp = nullptr;
    DWORD got = pSearchPathW(p_cstr, f_cstr, e_cstr, (DWORD)tmp.size(), tmp.data(), &fp);
    if (got >= tmp.size()) {
        if (got > 32767u) { tt_set_last_error(saved_err); return ST_NAME_TOO_LONG; }
        if (!tt::try_vec_grow(tmp, (size_t)got + 2)) { tt_set_last_error(saved_err); return ST_NO_MEMORY; }
        tmp.assign((size_t)got + 2, 0);
        fp = nullptr;
        got = pSearchPathW(p_cstr, f_cstr, e_cstr, (DWORD)tmp.size(), tmp.data(), &fp);
    }
    tt_set_last_error(saved_err);
    if (got == 0 || got >= tmp.size()) return ST_NO_SUCH_FILE;

    SIZE_T out_bytes = (SIZE_T)got * sizeof(WCHAR);
    SIZE_T need = out_bytes + sizeof(WCHAR);
    if (need > 0xFFFEu) return ST_NAME_TOO_LONG;
    SIZE_T fp_prefix = (fp && fp >= tmp.data() && fp <= tmp.data() + got) ? (SIZE_T)(fp - tmp.data()) : 0;

    if (caller_buf && cb_snap.Buffer && cb_snap.MaximumLength >= need) {
        if (!tt_probe_write_range(cb_snap.Buffer, need, &st)) return st;
        if (!tt_poke_copy(cb_snap.Buffer, tmp.data(), need)) return ST_ACCESS_VIOLATION;
        USHORT out_len = (USHORT)out_bytes;
        if (!tt_poke_copy(&caller_buf->Length, &out_len, sizeof out_len)) return ST_ACCESS_VIOLATION;
        if (full_name_out && !tt_poke_copy(full_name_out, &caller_buf, sizeof caller_buf)) return ST_ACCESS_VIOLATION;
        if (file_part_size && !tt_poke_copy(file_part_size, &fp_prefix, sizeof fp_prefix)) return ST_ACCESS_VIOLATION;
        if (len_needed && !tt_poke_copy(len_needed, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    if (dyn_str) {
        WCHAR *mem = (WCHAR *)tt_heap_alloc(need, false);
        if (!mem) return ST_NO_MEMORY;
        memcpy(mem, tmp.data(), need);
        UNICODE_STRING ds = {};
        ds.Length = (USHORT)out_bytes;
        ds.MaximumLength = (USHORT)need;
        ds.Buffer = mem;
        if (!tt_poke_copy(dyn_str, &ds, sizeof ds)) {
            tt_heap_free(mem);
            return ST_ACCESS_VIOLATION;
        }
        if ((full_name_out && !tt_poke_copy(full_name_out, &dyn_str, sizeof dyn_str)) ||
            (file_part_size && !tt_poke_copy(file_part_size, &fp_prefix, sizeof fp_prefix)) ||
            (len_needed && !tt_poke_copy(len_needed, &need, sizeof need))) {
            UNICODE_STRING zero_ds = {};
            tt_poke_copy(dyn_str, &zero_ds, sizeof zero_ds);
            tt_heap_free(mem);
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    if (len_needed && !tt_poke_copy(len_needed, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    return ST_BUFFER_TOO_SMALL;
}

/* ================================================================== String / NLS / Encoding exports */

static WINAPI TT_NOSP NTSTATUS tt_RtlValidateUnicodeString(ULONG flags, const UNICODE_STRING *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!str) return ST_SUCCESS; /* Windows explicitly returns STATUS_SUCCESS for NULL String */
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(str, &u, &st)) return st;
    if ((u.Length & 1u) || (u.MaximumLength & 1u)) return ST_INVALID_PARAMETER;
    if (u.Length > u.MaximumLength) return ST_INVALID_PARAMETER;
    if (u.MaximumLength > 0xFFFEu) return ST_INVALID_PARAMETER;
    if (!u.Buffer && (u.Length != 0 || u.MaximumLength != 0)) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP void tt_RtlRunEncodeUnicodeString(BYTE *seed_ptr, UNICODE_STRING *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!seed_ptr || !str) return;
    BYTE seed = 0;
    if (!tt_probe_read_val(seed_ptr, &seed, &st)) return;
    if (!tt_probe_write_range(seed_ptr, 1, &st)) return;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(str, &u, &st)) return;
    if (seed == 0) {
        static uint32_t g_seed_seq = 0x13;
        seed = (BYTE)(__atomic_add_fetch(&g_seed_seq, 1, __ATOMIC_RELAXED) | 1u);
        *seed_ptr = seed;
    }
    if (u.Length == 0 || !u.Buffer) return;
    if (!tt_probe_write_range(u.Buffer, u.Length, &st)) return;
    BYTE *p = (BYTE *)u.Buffer;
    p[0] ^= (BYTE)(seed | 0x43u);
    for (USHORT i = 1; i < u.Length; i++)
        p[i] ^= (BYTE)(p[i - 1] ^ seed);
}

static WINAPI TT_NOSP void tt_RtlRunDecodeUnicodeString(BYTE seed, UNICODE_STRING *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(str, &u, &st)) return;
    if (u.Length == 0 || !u.Buffer) return;
    if (!tt_probe_write_range(u.Buffer, u.Length, &st)) return;
    BYTE *p = (BYTE *)u.Buffer;
    for (USHORT i = u.Length; i > 1; i--)
        p[i - 1] ^= (BYTE)(p[i - 2] ^ seed);
    p[0] ^= (BYTE)(seed | 0x43u);
}

static WINAPI NTSTATUS tt_RtlConsoleMultiByteToUnicodeN(WCHAR *dst, ULONG max_dst_bytes,
    ULONG *res_bytes, const char *src, ULONG src_bytes, ULONG *special_char)
{
    NTSTATUS st = ST_SUCCESS;
    if (res_bytes && !tt_probe_write_val(res_bytes, (ULONG)0, &st)) return st;
    if (special_char && !tt_probe_write_val(special_char, (ULONG)0, &st)) return st;
    if (src_bytes > 0 && (!src || !tt_probe_read_range(src, src_bytes, &st)))
        return src ? st : ST_ACCESS_VIOLATION;
    ULONG wcap = max_dst_bytes / sizeof(WCHAR);
    if (wcap > 0 && (!dst || !tt_probe_write_range(dst, (size_t)wcap * sizeof(WCHAR), &st)))
        return dst ? st : ST_ACCESS_VIOLATION;
    if (src_bytes == 0 || wcap == 0) return ST_SUCCESS;
    int slen = (src_bytes > (ULONG)INT_MAX) ? INT_MAX : (int)src_bytes;
    int dcap = (wcap > (ULONG)INT_MAX) ? INT_MAX : (int)wcap;
    int got = tt_mb_to_utf16(tt_oemcp, src, slen, dst, dcap);
    if (got < 0) got = dcap; /* Truncated: dcap UTF-16 code units were written */
    if (got > dcap) got = dcap;
    if (res_bytes) *res_bytes = (ULONG)got * sizeof(WCHAR);
    if (special_char) {
        ULONG sp = 0;
        for (int i = 0; i < got; i++) {
            if (dst[i] < 0x20u) { sp = (ULONG)(i + 1); break; }
        }
        *special_char = sp;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlConvertUiListToApiList(const UNICODE_STRING *ui_list,
    UNICODE_STRING *api_list, BOOLEAN blank_is_sep)
{
    NTSTATUS st = ST_SUCCESS;
    if (!api_list) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(api_list, sizeof(*api_list), &st)) return st;
    if (!ui_list) return ST_INVALID_PARAMETER;
    std::u16string u;
    if (!probe_ustr_read(ui_list, u, &st)) return st;

    auto is_delim = [blank_is_sep](WCHAR c) -> bool {
        if (c == ',' || c == ';') return true;
        if (blank_is_sep && (c == ' ' || c == '\t')) return true;
        return false;
    };
    const WCHAR *s = reinterpret_cast<const WCHAR *>(u.data());
    size_t n = u.size();
    std::vector<WCHAR> out;
    if (!tt::try_vec_grow(out, n + 1)) return ST_NO_MEMORY;
    size_t i = 0;
    while (i < n) {
        while (i < n && (is_delim(s[i]) || s[i] == ' ' || s[i] == '\t')) i++;
        if (i >= n) break;
        size_t start = i;
        while (i < n && !is_delim(s[i])) i++;
        size_t end = i;
        while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t')) end--;
        if (end > start) {
            out.insert(out.end(), s + start, s + end);
            out.push_back(0);
        }
    }
    SIZE_T out_bytes = out.size() * sizeof(WCHAR);
    if (out_bytes + sizeof(WCHAR) > 0xFFFEu) return ST_NAME_TOO_LONG;
    WCHAR *mem = (WCHAR *)tt_heap_alloc(out_bytes + sizeof(WCHAR), false);
    if (!mem) return ST_NO_MEMORY;
    if (out_bytes) memcpy(mem, out.data(), out_bytes);
    mem[out.size()] = 0;
    api_list->Buffer = mem;
    api_list->Length = (USHORT)out_bytes;
    api_list->MaximumLength = (USHORT)(out_bytes + sizeof(WCHAR));
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_RtlCutoverTimeToSystemTime(const TIME_FIELDS_ *cutover,
    LONGLONG *sys_time, const LONGLONG *cur_time, BOOLEAN this_year_only)
{
    NTSTATUS st = ST_SUCCESS;
    if (!cutover || !sys_time || !cur_time) return FALSE;
    TIME_FIELDS_ tf = {};
    LONGLONG now = 0;
    if (!tt_probe_read_val(cutover, &tf, &st) || !tt_probe_read_val(cur_time, &now, &st)) return FALSE;
    if (!tt_probe_write_range(sys_time, sizeof(*sys_time), &st)) return FALSE;
    typedef BOOLEAN (WINAPI *tf2t_t)(const TIME_FIELDS_ *, LONGLONG *);
    typedef void (WINAPI *t2tf_t)(const LONGLONG *, TIME_FIELDS_ *);
    static void *tf2t_slot_, *t2tf_slot_;
    auto pTf2T = (tf2t_t)tt_cached_builtin(&tf2t_slot_, "ntdll", "RtlTimeFieldsToTime");
    auto pT2Tf = (t2tf_t)tt_cached_builtin(&t2tf_slot_, "ntdll", "RtlTimeToTimeFields");
    if (!pTf2T || !pT2Tf) return FALSE;

    if (tf.Year != 0) {
        LONGLONG out = 0;
        if (!pTf2T(&tf, &out)) return FALSE;
        *sys_time = out;
        return TRUE;
    }
    if (tf.Month < 1 || tf.Month > 12 || tf.Day < 1 || tf.Day > 5 || tf.Weekday < 0 || tf.Weekday > 6)
        return FALSE;

    auto days_in_month = [](SHORT y, SHORT m) -> SHORT {
        static const SHORT kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
        SHORT d = kDays[m - 1];
        if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0))) d = 29;
        return d;
    };
    auto compute_for_year = [&](SHORT year, LONGLONG *out) -> bool {
        TIME_FIELDS_ first = { year, tf.Month, 1, 0, 0, 0, 0, 0 };
        LONGLONG t1 = 0;
        if (!pTf2T(&first, &t1)) return false;
        TIME_FIELDS_ first_out = {};
        pT2Tf(&t1, &first_out);
        int delta = (tf.Weekday - first_out.Weekday + 7) % 7;
        int day = 1 + delta + (tf.Day - 1) * 7;
        int dim = days_in_month(year, tf.Month);
        while (day > dim) day -= 7;
        TIME_FIELDS_ target = { year, tf.Month, (SHORT)day, tf.Hour, tf.Minute, tf.Second, tf.Milliseconds, tf.Weekday };
        return pTf2T(&target, out) != FALSE;
    };

    TIME_FIELDS_ cur_tf = {};
    pT2Tf(&now, &cur_tf);
    LONGLONG res = 0;
    if (!compute_for_year(cur_tf.Year, &res)) return FALSE;
    if (!this_year_only && res < now) {
        if (!compute_for_year((SHORT)(cur_tf.Year + 1), &res)) return FALSE;
    }
    *sys_time = res;
    return TRUE;
}

static WINAPI NTSTATUS tt_RtlDnsHostNameToComputerName(UNICODE_STRING *comp_name,
    const UNICODE_STRING *dns_name, BOOLEAN alloc)
{
    NTSTATUS st = ST_SUCCESS;
    if (!comp_name || !dns_name) return ST_INVALID_PARAMETER;
    UNICODE_STRING dst = {};
    std::u16string src;
    if (!tt_probe_read_val(comp_name, &dst, &st)) return st;
    if (!tt_probe_write_range(comp_name, sizeof(*comp_name), &st)) return st;
    if (!probe_ustr_read(dns_name, src, &st)) return st;
    size_t n = src.size();
    if (n == 0) return ST_INVALID_COMPUTER_NAME;
    size_t label_len = 0;
    while (label_len < n && src[label_len] != u'.') label_len++;
    if (label_len == 0) return ST_INVALID_COMPUTER_NAME;
    if (label_len > 15) label_len = 15; /* MAX_COMPUTERNAME_LENGTH */
    WCHAR out[16];
    static const char kBad[] = "\\/:*?\"<>|[]+=;,";
    for (size_t i = 0; i < label_len; i++) {
        WCHAR c = (WCHAR)src[i];
        if (c < 0x20u || (c < 0x80u && strchr(kBad, (char)c))) return ST_INVALID_COMPUTER_NAME;
        out[i] = upcase_w(c);
    }
    out[label_len] = 0;
    USHORT bytes = (USHORT)(label_len * sizeof(WCHAR));
    USHORT need = (USHORT)(bytes + sizeof(WCHAR));
    if (alloc) {
        WCHAR *mem = (WCHAR *)tt_heap_alloc(need, false);
        if (!mem) return ST_NO_MEMORY;
        memcpy(mem, out, need);
        UNICODE_STRING res = {};
        res.Length = bytes;
        res.MaximumLength = need;
        res.Buffer = mem;
        if (!tt_probe_write_range(comp_name, sizeof(*comp_name), &st) ||
            !tt_poke_copy(comp_name, &res, sizeof res)) {
            tt_heap_free(mem);
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    if (dst.MaximumLength < need) return ST_BUFFER_OVERFLOW;
    if (!dst.Buffer || !tt_probe_write_range(dst.Buffer, need, &st)) return dst.Buffer ? st : ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(comp_name, sizeof(*comp_name), &st)) return st;
    if (!tt_poke_copy(dst.Buffer, out, need)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(&comp_name->Length, &bytes, sizeof bytes)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGenerate8dot3Name(const UNICODE_STRING *name,
    BOOLEAN allow_ext, GENERATE_NAME_CONTEXT_ *ctx, UNICODE_STRING *name83)
{
    NTSTATUS st = ST_SUCCESS;
    if (!name || !ctx || !name83) return ST_INVALID_PARAMETER;
    UNICODE_STRING dst = {};
    std::u16string src;
    GENERATE_NAME_CONTEXT_ c = {};
    if (!probe_ustr_read(name, src, &st)) return st;
    if (!tt_probe_read_val(ctx, &c, &st)) return st;
    if (!tt_probe_write_range(ctx, sizeof(*ctx), &st)) return st;
    if (!tt_probe_read_val(name83, &dst, &st)) return st;
    if (!tt_probe_write_range(name83, sizeof(*name83), &st)) return st;
    if (dst.MaximumLength < 24 || !dst.Buffer) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(dst.Buffer, dst.MaximumLength, &st)) return st;

    auto is_fat_illegal = [allow_ext](WCHAR ch) -> bool {
        if (ch < 0x20u || ch == ' ' || ch == '.') return true;
        if (!allow_ext && ch >= 0x80u) return true;
        static const char kIll[] = "\"*+,/:;<=>?[\\]|";
        return ch < 0x80u && strchr(kIll, (char)ch) != nullptr;
    };

    if (c.LastIndexValue == 0 && c.NameLength == 0) {
        size_t n = src.size();
        size_t last_dot = n;
        for (size_t i = n; i > 0; i--) {
            if (src[i - 1] == u'.') { last_dot = i - 1; break; }
        }
        USHORT cksum = 0;
        for (size_t i = 0; i < n; i++)
            cksum = (USHORT)(((cksum & 1u) ? 0x8000u : 0u) + (cksum >> 1) + (WCHAR)src[i]);
        c.Checksum = cksum;
        c.CheckSumInserted = FALSE;
        size_t blen = 0;
        for (size_t i = 0; i < last_dot && blen < 8; i++) {
            WCHAR ch = (WCHAR)src[i];
            if (ch == ' ' || ch == '.') continue;
            if (is_fat_illegal(ch)) ch = '_';
            else ch = upcase_w(ch);
            c.NameBuffer[blen++] = ch;
        }
        if (blen == 0) c.NameBuffer[blen++] = '_';
        c.NameLength = (UCHAR)blen;
        size_t elen = 0;
        if (last_dot < n && last_dot + 1 < n) {
            c.ExtensionBuffer[elen++] = '.';
            for (size_t i = last_dot + 1; i < n && elen < 4; i++) {
                WCHAR ch = (WCHAR)src[i];
                if (ch == ' ' || ch == '.') continue;
                if (is_fat_illegal(ch)) ch = '_';
                else ch = upcase_w(ch);
                c.ExtensionBuffer[elen++] = ch;
            }
            if (elen == 1) elen = 0;
        }
        c.ExtensionLength = (ULONG)(elen * sizeof(WCHAR));
    }

    if (c.NameLength > 8) c.NameLength = 8;
    c.LastIndexValue++;
    WCHAR out[13];
    size_t out_n = 0;
    if (c.LastIndexValue <= 4 && !c.CheckSumInserted) {
        size_t base_keep = c.NameLength;
        if (base_keep > 6) base_keep = 6;
        for (size_t i = 0; i < base_keep; i++) out[out_n++] = c.NameBuffer[i];
        out[out_n++] = '~';
        out[out_n++] = (WCHAR)('0' + c.LastIndexValue);
    } else {
        if (!c.CheckSumInserted) {
            c.CheckSumInserted = TRUE;
            c.LastIndexValue = 1;
        }
        ULONG idx = c.LastIndexValue;
        char digits[16];
        int dlen = snprintf(digits, sizeof(digits), "%u", (unsigned)idx);
        if (dlen < 1) dlen = 1;
        if (dlen > 3) dlen = 3; /* 4 hex checksum + '~' + up to 3 digits <= 8 chars */
        size_t max_base = (5u + (size_t)dlen < 8u) ? (8u - 5u - (size_t)dlen) : 0u;
        size_t base_keep = c.NameLength < 2 ? (size_t)c.NameLength : 2u;
        if (base_keep > max_base) base_keep = max_base;
        for (size_t i = 0; i < base_keep; i++) out[out_n++] = c.NameBuffer[i];
        static const char kHex[] = "0123456789ABCDEF";
        out[out_n++] = (WCHAR)kHex[(c.Checksum >> 12) & 0xFu];
        out[out_n++] = (WCHAR)kHex[(c.Checksum >> 8) & 0xFu];
        out[out_n++] = (WCHAR)kHex[(c.Checksum >> 4) & 0xFu];
        out[out_n++] = (WCHAR)kHex[c.Checksum & 0xFu];
        out[out_n++] = '~';
        for (int i = 0; i < dlen && out_n < 8; i++) out[out_n++] = (WCHAR)digits[i];
    }
    size_t ext_chars = c.ExtensionLength / sizeof(WCHAR);
    if (ext_chars > 4) ext_chars = 4;
    for (size_t i = 0; i < ext_chars; i++) out[out_n++] = c.ExtensionBuffer[i];

    USHORT out_bytes = (USHORT)(out_n * sizeof(WCHAR));
    if (out_bytes > dst.MaximumLength) return ST_BUFFER_TOO_SMALL;
    out[out_n] = 0;
    size_t write_bytes = ((SIZE_T)out_bytes + sizeof(WCHAR) <= dst.MaximumLength)
        ? ((size_t)out_bytes + sizeof(WCHAR)) : (size_t)out_bytes;
    if (!tt_probe_write_range(dst.Buffer, write_bytes, &st) ||
        !tt_probe_write_range(name83, sizeof(*name83), &st) ||
        !tt_probe_write_range(ctx, sizeof(*ctx), &st))
        return st;
    if (!tt_poke_copy(dst.Buffer, out, write_bytes)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(&name83->Length, &out_bytes, sizeof out_bytes)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(ctx, &c, sizeof(c))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* ================================================================== Boot Status Data exports */

static WINAPI NTSTATUS tt_RtlCreateBootStatusDataFile(const UNICODE_STRING *file_name)
{
    NTSTATUS st = ST_SUCCESS;
    std::string upath;
    if (file_name) {
        std::u16string u;
        if (!probe_ustr_read(file_name, u, &st)) return st;
        if (!u.empty()) {
            std::string win;
            if (!nt_or_dos_to_utf8(u, win)) return ST_OBJECT_NAME_INVALID;
            char *p = tt_win_to_unix(win.c_str());
            if (!p) return ST_OBJECT_NAME_INVALID;
            upath.assign(p);
            free(p);
        }
    }
    bool is_default = upath.empty();
    if (is_default) upath = bsd_default_unix_path();
    bsd_flush_file(upath, 0, is_default);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlLockBootStatusData(HANDLE *file_handle)
{
    NTSTATUS st = ST_SUCCESS;
    if (!file_handle) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(file_handle, (HANDLE)nullptr, &st)) return st;
    std::string upath = bsd_default_unix_path();
    {
        tt::SysvScopedLock iolk(g_bsd_io_lock);
        uint64_t gen0 = 0;
        {
            tt::SysvScopedLock lk(g_bsd_lock);
            bsd_init_defaults_locked();
            gen0 = g_bsd_gen;
        }
        /* Skip loading disk if an unflushed in-memory mutation (gen0 > g_bsd_written_gen) is ahead of disk. */
        if (gen0 == g_bsd_written_gen) {
            BYTE tmp[BSD_FILE_SIZE];
            size_t got = bsd_read_file_io_locked(upath, tmp, sizeof(tmp));
            if (got >= 16) {
                tt::SysvScopedLock lk(g_bsd_lock);
                /* Only install disk snapshot if no in-memory mutation raced while reading. */
                if (g_bsd_gen == gen0) {
                    memset(g_bsd_data, 0, sizeof(g_bsd_data));
                    memcpy(g_bsd_data, tmp, got);
                }
            }
        }
    }
    bsd_handle_state *bs = new (std::nothrow) bsd_handle_state{ upath };
    if (!bs) return ST_NO_MEMORY;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete bs; return ST_NO_MEMORY; }
    o->u.custom.kind = BSD_CUSTOM_KIND;
    o->u.custom.data = bs;
    o->u.custom.destroy = bsd_destroy;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        tt_object_release(o);
        return ST_NO_MEMORY;
    }
    bool poked = tt_poke_copy(file_handle, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_RtlGetSetBootStatusData(HANDLE file_handle, BOOLEAN read_mode,
    ULONG data_class, void *buffer, ULONG buf_size, ULONG *ret_len)
{
    NTSTATUS st = ST_SUCCESS;
    if (ret_len && !tt_probe_write_val(ret_len, (ULONG)0, &st)) return st;
    tt::Ref o(tt_handle_get(file_handle, TT_OBJ_CUSTOM));
    if (!o) return ST_INVALID_HANDLE;
    if (o->u.custom.kind != BSD_CUSTOM_KIND || !o->u.custom.data)
        return ST_INVALID_HANDLE;
    if (data_class >= kBsdItemCount)
        return ST_INVALID_PARAMETER;
    const bsd_item_desc &desc = kBsdItems[data_class];
    if (ret_len) {
        ULONG sz = desc.size;
        if (!tt_poke_copy(ret_len, &sz, sizeof sz)) return ST_ACCESS_VIOLATION;
    }
    if (buf_size < desc.size)
        return ST_BUFFER_TOO_SMALL;
    if (!buffer)
        return ST_INVALID_PARAMETER;
    if (read_mode) {
        if (!tt_probe_write_range(buffer, desc.size, &st)) return st;
        BYTE tmp[64];
        {
            tt::SysvScopedLock lk(g_bsd_lock);
            bsd_init_defaults_locked();
            memcpy(tmp, g_bsd_data + desc.offset, desc.size);
        }
        if (!tt_poke_copy(buffer, tmp, desc.size)) return ST_ACCESS_VIOLATION;
    } else {
        if (!tt_probe_read_range(buffer, desc.size, &st)) return st;
        BYTE tmp[64];
        if (!tt_peek_copy(tmp, buffer, desc.size)) return ST_ACCESS_VIOLATION;
        bsd_handle_state *bs = static_cast<bsd_handle_state *>(o->u.custom.data);
        uint64_t my_gen = 0;
        {
            tt::SysvScopedLock lk(g_bsd_lock);
            bsd_init_defaults_locked();
            memcpy(g_bsd_data + desc.offset, tmp, desc.size);
            my_gen = ++g_bsd_gen;
        }
        bsd_flush_file(bs->unix_path, my_gen, true);
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUnlockBootStatusData(HANDLE file_handle)
{
    tt_object *o = tt_handle_get(file_handle, TT_OBJ_CUSTOM);
    if (!o) return ST_INVALID_HANDLE;
    if (o->u.custom.kind != BSD_CUSTOM_KIND || !o->u.custom.data) {
        tt_object_release(o);
        return ST_INVALID_HANDLE;
    }
    bsd_handle_state *bs = static_cast<bsd_handle_state *>(o->u.custom.data);
    bsd_flush_file(bs->unix_path, 0, true);
    bool closed = tt_handle_close_if(file_handle, o);
    tt_object_release(o);
    return closed ? ST_SUCCESS : ST_INVALID_HANDLE;
}

/* ================================================================== Volume / Atom / Legacy Callouts */

static WINAPI NTSTATUS tt_RtlCreateSystemVolumeInformationFolder(const UNICODE_STRING *volume_root)
{
    NTSTATUS st = ST_SUCCESS;
    std::u16string u;
    if (!probe_ustr_read(volume_root, u, &st)) return st;
    if (u.empty()) return ST_OBJECT_NAME_INVALID;
    std::string win;
    if (!nt_or_dos_to_utf8(u, win)) return ST_OBJECT_NAME_INVALID;
    if (win.empty()) return ST_OBJECT_NAME_INVALID;
    char *root_u = tt_win_to_unix(win.c_str());
    if (!root_u) return ST_OBJECT_PATH_NOT_FOUND;
    int root_fd;
    do { root_fd = open(root_u, O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (root_fd < 0 && errno == EINTR);
    free(root_u);
    if (root_fd < 0) return ST_OBJECT_PATH_NOT_FOUND;
    if (mkdirat(root_fd, "System Volume Information", 0755) == 0) {
        close(root_fd);
        return ST_SUCCESS;
    }
    if (errno == EEXIST) {
        struct stat st = {};
        bool is_dir = (fstatat(root_fd, "System Volume Information", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode));
        close(root_fd);
        return is_dir ? ST_SUCCESS : ST_NOT_A_DIRECTORY;
    }
    close(root_fd);
    return ST_UNSUCCESSFUL;
}

static WINAPI NTSTATUS tt_RtlInitializeAtomPackage(ULONG alloc_tag)
{
    __atomic_store_n(&g_atom_pkg_tag, alloc_tag, __ATOMIC_RELAXED);
    return ST_SUCCESS;
}

static WINAPI void tt_RtlSetUnicodeCallouts(void *callouts)
{
    __atomic_store_n(&g_unicode_callouts, callouts, __ATOMIC_RELEASE);
}

TT_EXPORTS("ntdll", ntdll_rtl_str_ext,
    TT_X(RtlpEnsureBufferSize), TT_X(RtlMultiAppendUnicodeStringBuffer),
    TT_X(RtlAppendPathElement),
    TT_X(RtlGetLengthWithoutTrailingPathSeperators),
    TT_X(RtlGetLengthWithoutLastFullDosOrNtPathElement),
    TT_X(RtlpApplyLengthFunction),
    TT_X(RtlNtPathNameToDosPathName),
    TT_X(RtlDosSearchPath_Ustr),
    TT_X(RtlValidateUnicodeString),
    TT_X(RtlRunEncodeUnicodeString), TT_X(RtlRunDecodeUnicodeString),
    TT_X(RtlConsoleMultiByteToUnicodeN),
    TT_X(RtlConvertUiListToApiList),
    TT_X(RtlCutoverTimeToSystemTime),
    TT_X(RtlDnsHostNameToComputerName),
    TT_X(RtlGenerate8dot3Name),
    TT_X(RtlCreateBootStatusDataFile), TT_X(RtlLockBootStatusData),
    TT_X(RtlGetSetBootStatusData), TT_X(RtlUnlockBootStatusData),
    TT_X(RtlCreateSystemVolumeInformationFolder),
    TT_X(RtlInitializeAtomPackage),
    TT_X(RtlSetUnicodeCallouts))
