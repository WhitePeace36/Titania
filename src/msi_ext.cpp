/*
 * msi_ext.cpp: Extended Windows Installer database, transform, UI preview, transaction,
 * and Authenticode signature APIs.
 *
 *   Database Export / Import:   MsiDatabaseExportA/W, MsiDatabaseImportA/W (real MSI IDT format)
 *   Database Merge:             MsiDatabaseMergeA/W (schema + row conflict tracking)
 *   Transform Generation:       MsiDatabaseGenerateTransformA/W, MsiCreateTransformSummaryInfoA/W
 *   UI Preview:                 MsiEnableUIPreview, MsiPreviewDialogA/W, MsiPreviewBillboardA/W
 *   Transactions:               MsiBeginTransactionA/W, MsiJoinTransaction, MsiEndTransaction
 *   Signature Verification:     MsiGetFileSignatureInformationA/W (wired to wintrust/crypt32)
 */
#include "msi.h"
#include "com.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/guest_probe.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>
#include <new>

using namespace msi;

namespace msi {
bool blob_fd_info(const Blob *b, int *fd_out, uint64_t *size_out); /* msi_api.cpp */
std::shared_ptr<Blob> make_fd_blob(int fd, uint64_t fsz); /* msi_api.cpp */
}

namespace {

const ustr SUMINFO_STREAM = u"\005SummaryInformation";
constexpr DWORD ERR_NO_DATA = 232;
constexpr uint64_t INLINE_IDT_STREAM_BYTES = 64ull << 20;

template <class T> Ptr<T> get_obj(DWORD h, ObjType t)
{
    return Ptr<T>(static_cast<T *>(handle_get(h, t)));
}

/* Load a binary .ibd stream file: <= 64 MiB into inline Blob (via fallible TryBuf), > 64 MiB via fd-backed make_fd_blob. */
std::shared_ptr<Blob> load_unix_stream_blob(const std::string &path, UINT *err_out)
{
    if (err_out) *err_out = E_FUNCTION_FAILED;
    if (path.empty()) return {};
    struct stat st{};
    int fd = tt_open_regular_ro(path.c_str(), &st, true);
    if (fd < 0) return {};
    /* MSI MsiRecordDataSize returns DWORD -> single stream wire limit is UINT32_MAX */
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)UINT32_MAX) {
        close(fd);
        if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
        return {};
    }
    if ((uint64_t)st.st_size > INLINE_IDT_STREAM_BYTES) {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        auto b = make_fd_blob(fd, (uint64_t)st.st_size);
        if (!b) {
            close(fd);
            if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
        }
        return b;
    }
    tt::TryBuf tb;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk, sizeof(chunk));
        if (r < 0) { close(fd); return {}; }
        if (r == 0) break;
        if ((uint64_t)r > INLINE_IDT_STREAM_BYTES - (uint64_t)tb.size()) {
            /* File grew past inline threshold while reading: switch to fd-backed streaming */
            struct stat st2{};
            if (fstat(fd, &st2) != 0 || st2.st_size < 0 || (uint64_t)st2.st_size > (uint64_t)UINT32_MAX) {
                close(fd);
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                return {};
            }
            int fl = fcntl(fd, F_GETFL);
            if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
            auto b = make_fd_blob(fd, (uint64_t)st2.st_size);
            if (!b) {
                close(fd);
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
            }
            return b;
        }
        if (!tb.append(chunk, (size_t)r)) {
            close(fd);
            if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
            return {};
        }
    }
    close(fd);
    auto b = tt::try_make_shared<Blob>();
    if (!b) { if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY; return {}; }
    if (tb.size()) {
        const uint8_t *p = (const uint8_t *)tb.data();
        b->data.assign(p, p + tb.size());
    }
    return b;
}

/* Stream an fd-backed Blob to disk in 64 KiB chunks without loading the whole file into RAM. */
bool export_fd_blob_to_file(int src_fd, uint64_t size, const std::string &dst_unix)
{
    tt::KeepErrno ke;
    size_t sl = dst_unix.rfind('/');
    std::string dir = sl != std::string::npos ? dst_unix.substr(0, sl + 1) : std::string();
    static uint64_t seq;
    std::string tmp;
    int dfd = -1;
    for (int tries = 0; tries < 64; tries++) {
        uint64_t n = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
        tmp = dir + ".tt-msi-" + std::to_string((unsigned)getpid()) + "-" + std::to_string((unsigned long long)n) + ".tmp";
        do { dfd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644); } while (dfd < 0 && errno == EINTR);
        if (dfd >= 0 || errno != EEXIST) break;
    }
    if (dfd < 0) return false;
    uint8_t sbuf[2048];
    uint8_t *hbuf = (uint8_t *)malloc(65536u);
    uint8_t *chunk = hbuf ? hbuf : sbuf;
    size_t csz = hbuf ? 65536u : sizeof(sbuf);
    uint64_t off = 0;
    bool ok = true;
    while (off < size) {
        size_t want = (size - off) < csz ? (size_t)(size - off) : csz;
        ssize_t got = tt_pread_some(src_fd, chunk, want, off);
        if (got <= 0 || !tt_write_all_fd(dfd, chunk, (size_t)got)) { ok = false; break; }
        off += (uint64_t)got;
    }
    free(hbuf);
    if (ok && tt_fd_sync(dfd, false) != 0) ok = false;
    if (close(dfd) != 0) ok = false;
    if (!ok || rename(tmp.c_str(), dst_unix.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    std::string pdir = dir.empty() ? std::string(".") : dir;
    int pfd;
    do { pfd = open(pdir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (pfd < 0 && errno == EINTR);
    if (pfd >= 0) {
        int e = tt_fd_sync(pfd, false);
        close(pfd);
        if (e && e != EROFS) return false;
    }
    return true;
}

/* Sequential 64 KiB streaming line reader for .idt files (1 line of RAM at a time via reused TryBuf). */
struct IdtLineReader {
    int fd = -1;
    uint8_t chunk[2048];
    size_t cpos = 0, clen = 0;
    bool eof = false;
    tt::TryBuf line;
    ~IdtLineReader() { if (fd >= 0) close(fd); }
    bool open_file(const std::string &path)
    {
        if (path.empty()) return false;
        struct stat st{};
        fd = tt_open_regular_ro(path.c_str(), &st, true);
        return fd >= 0;
    }
    /* Returns true if a line was read into `line` (without CR/LF), false on EOF or error (*err_out != 0 on error). */
    bool next(UINT *err_out)
    {
        if (err_out) *err_out = 0;
        line.drop_front(line.size());
        if (fd < 0 || eof) return false;
        bool saw_any = false;
        for (;;) {
            if (cpos == clen) {
                ssize_t r = tt_read_some_fd(fd, chunk, sizeof(chunk));
                if (r < 0) { if (err_out) *err_out = E_FUNCTION_FAILED; return false; }
                if (r == 0) {
                    eof = true;
                    if (!saw_any) return false;
                    if (line.size() > 0 && line.data()[line.size() - 1] == '\r') {
                        /* strip trailing CR on final line */
                        size_t n = line.size() - 1;
                        tt::TryBuf trimmed;
                        if (n && !trimmed.append(line.data(), n)) {
                            if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                            return false;
                        }
                        line.swap(trimmed);
                    }
                    return true;
                }
                cpos = 0;
                clen = (size_t)r;
            }
            saw_any = true;
            const uint8_t *nl = (const uint8_t *)memchr(chunk + cpos, '\n', clen - cpos);
            size_t seg = nl ? (size_t)(nl - (chunk + cpos)) : (clen - cpos);
            size_t copy_len = seg;
            bool strip_prev_cr = false;
            if (nl) {
                if (copy_len > 0 && chunk[cpos + copy_len - 1] == '\r') copy_len--;
                else if (copy_len == 0 && line.size() > 0 && line.data()[line.size() - 1] == '\r') strip_prev_cr = true;
            }
            if (copy_len && !line.append(chunk + cpos, copy_len)) {
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            if (strip_prev_cr) {
                size_t n = line.size() - 1;
                tt::TryBuf trimmed;
                if (n && !trimmed.append(line.data(), n)) {
                    if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                    return false;
                }
                line.swap(trimmed);
            }
            if (nl) {
                cpos += seg + 1;
                return true;
            }
            cpos = clen;
        }
    }
};

ustr join_win_path(const ustr &folder, const ustr &file)
{
    if (folder.empty()) return file;
    ustr out = folder;
    if (out.back() != u'\\' && out.back() != u'/') out.push_back(u'\\');
    out += file;
    return out;
}

bool is_safe_filename_component(const ustr &s)
{
    if (s.empty() || s.size() > 255 || s == u"." || s == u"..") return false;
    for (char16_t c : s) {
        if (c == 0 || c == u'/' || c == u'\\' || c == u':') return false;
    }
    return true;
}

bool is_safe_table_name(const ustr &s)
{
    if (!is_safe_filename_component(s)) return false;
    if (s == u"_Tables" || s == u"_Columns" || s == u"_Streams" || s == u"_Storages" ||
        s == u"_StringPool" || s == u"_StringData" || s == u"_SummaryInformation")
        return false;
    return true;
}

bool ensure_dir_unix(const std::string &dir)
{
    if (dir.empty()) return false;
    struct stat st;
    if (lstat(dir.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    if (mkdir(dir.c_str(), 0755) == 0) return true;
    return errno == EEXIST && lstat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

/* Lock two Database objects in canonical pointer order to prevent ABBA deadlocks. */
struct DualDbLock {
    pthread_mutex_t *ma_ = nullptr;
    pthread_mutex_t *mb_ = nullptr;
    __attribute__((always_inline)) DualDbLock(Database *d1, Database *d2)
    {
        if (d1 == d2) {
            if (d1) { ma_ = &d1->lock; ::tt_mutex_lock_ns(ma_); }
        } else {
            Database *a = (uintptr_t)d1 < (uintptr_t)d2 ? d1 : d2;
            Database *b = (uintptr_t)d1 < (uintptr_t)d2 ? d2 : d1;
            if (a) { ma_ = &a->lock; ::tt_mutex_lock_ns(ma_); }
            if (b) { mb_ = &b->lock; ::tt_mutex_lock_ns(mb_); }
        }
    }
    __attribute__((always_inline)) ~DualDbLock()
    {
        if (mb_) ::tt_mutex_unlock_ns(mb_);
        if (ma_) ::tt_mutex_unlock_ns(ma_);
    }
    DualDbLock(const DualDbLock &) = delete;
    DualDbLock &operator=(const DualDbLock &) = delete;
};

/* ------------------------------------------------------------------ IDT Export / Import */

std::string idt_unescape(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c == 0x10) out.push_back('\t');
        else if (c == 0x11) out.push_back('\r');
        else if (c == 0x19 || c == 0x00) out.push_back('\n');
        else if (c == '\r') continue;
        else out.push_back((char)c);
    }
    return out;
}

std::vector<std::string> split_tabs_buf(const char *data, size_t len)
{
    std::vector<std::string> out;
    size_t pos = 0;
    for (;;) {
        const char *tab = pos < len ? (const char *)memchr(data + pos, '\t', len - pos) : nullptr;
        if (!tab) {
            out.emplace_back(pos < len ? data + pos : "", len - pos);
            break;
        }
        size_t t = (size_t)(tab - data);
        out.emplace_back(data + pos, t - pos);
        pos = t + 1;
    }
    return out;
}

bool is_all_digits(const std::string &s)
{
    if (s.empty()) return false;
    for (unsigned char c : s) if (c < '0' || c > '9') return false;
    return true;
}

bool parse_idt_type(const std::string &spec, int &out_type)
{
    if (spec.size() < 2) return false;
    char ch = spec[0];
    std::string num = spec.substr(1);
    if (!is_all_digits(num)) return false;
    uint32_t w = 0;
    for (unsigned char c : num) {
        uint32_t d = (uint32_t)(c - '0');
        if (w > (255u - d) / 10u) return false;
        w = w * 10u + d;
    }
    int t = T_VALID;
    switch (ch) {
    case 'S': t |= T_NULLABLE; /* fallthrough */
    case 's': t |= T_SHORT | T_STRING | (int)(w & 0xFF); break;
    case 'G': t |= T_NULLABLE; /* fallthrough */
    case 'g': t |= T_SHORT | T_STRING | (int)(w & 0xFF); break;
    case 'L': t |= T_NULLABLE; /* fallthrough */
    case 'l': t |= T_SHORT | T_STRING | T_LOCALIZABLE | (int)(w & 0xFF); break;
    case 'I': case 'J': t |= T_NULLABLE; /* fallthrough */
    case 'i': case 'j':
        if (w != 0 && w != 1 && w != 2 && w != 4) return false;
        t |= (w <= 2 ? (T_SHORT | 2) : 4);
        break;
    case 'V': case 'O': t |= T_NULLABLE; /* fallthrough */
    case 'v': case 'o':
        if (w != 0) return false;
        t |= T_STRING;   /* binary: (t & ~T_NULLABLE) == (T_VALID | T_STRING), no T_SHORT */
        break;
    default: return false;
    }
    out_type = t;
    return true;
}

UINT db_export_impl(DWORD hdb, const ustr &table_name, const ustr &folder, const ustr &filename)
{
    Ptr<Database> db = get_obj<Database>(hdb, O_DB);
    if (!db) return ERROR_INVALID_HANDLE;
    if (table_name.empty() || folder.empty() || filename.empty()) return ERROR_INVALID_PARAMETER;
    if (!is_safe_filename_component(filename)) return E_FUNCTION_FAILED;

    tt::TryBuf out;
    struct PendingBlob { std::shared_ptr<Blob> blob; ustr ibd_name; };
    std::vector<PendingBlob> pending_blobs;
    auto append_escaped = [&](const std::string &s) -> bool {
        size_t need = 0;
        if (__builtin_add_overflow(out.size(), s.size(), &need) || !out.reserve(need)) return false;
        for (unsigned char ch : s) {
            char c = (ch == '\t') ? '\x10' : (ch == '\r') ? '\x11' : (ch == '\n') ? '\x19' : (char)ch;
            if (!out.append(&c, 1)) return false;
        }
        return true;
    };
    auto append_cp = [&](const ustr &u, UINT cp, bool escape) -> bool {
        size_t est = 0;
        if (__builtin_mul_overflow(u.size(), (size_t)4, &est) ||
            __builtin_add_overflow(est, (size_t)16, &est) ||
            !tt::try_alloc_probe(est))
            return false;
        std::string enc = cp_encode(u, cp);
        return escape ? append_escaped(enc) : out.append(enc.data(), enc.size());
    };
    {
        tt::SysvScopedLock lock(db->lock);
        if (table_name == u"_ForceCodepage") {
            unsigned cp = (unsigned)db->codepage;
            lock.unlock();
            char buf[64];
            int n = snprintf(buf, sizeof buf, "\r\n\r\n%u\t_ForceCodepage\r\n", cp);
            return n > 0 && !tt_save_replace(unix_path(join_win_path(folder, filename)).c_str(), buf, (size_t)n) ? ERROR_SUCCESS : E_FUNCTION_FAILED;
        }
        if (!is_safe_table_name(table_name)) return E_FUNCTION_FAILED;
        Table *t = db->table(table_name);
        if (!t) return E_FUNCTION_FAILED;

        std::vector<size_t> pcols;
        if (!tt::try_vec_grow(pcols, t->cols.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (size_t c = 0; c < t->cols.size(); c++) {
            if (!(t->cols[c].type & T_TEMPORARY)) pcols.push_back(c);
        }
        if (pcols.empty()) return E_FUNCTION_FAILED;

        /* Line 1: column names */
        for (size_t i = 0; i < pcols.size(); i++) {
            if (i && !out.append("\t", 1)) return ERROR_NOT_ENOUGH_MEMORY;
            if (!append_cp(t->cols[pcols[i]].name, db->codepage, false)) return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!out.append("\r\n", 2)) return ERROR_NOT_ENOUGH_MEMORY;

        /* Line 2: column type specifications */
        for (size_t i = 0; i < pcols.size(); i++) {
            if (i && !out.append("\t", 1)) return ERROR_NOT_ENOUGH_MEMORY;
            std::string ts = u8(type_string(t->cols[pcols[i]].type));
            if (!out.append(ts.data(), ts.size())) return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!out.append("\r\n", 2)) return ERROR_NOT_ENOUGH_MEMORY;

        /* Line 3: [codepage\t]TableName\tKey1[\tKey2...] */
        if (db->codepage && db->codepage != 1252) {
            char cpbuf[32];
            int n = snprintf(cpbuf, sizeof cpbuf, "%u\t", (unsigned)db->codepage);
            if (n > 0 && !out.append(cpbuf, (size_t)n)) return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!append_cp(table_name, db->codepage, false)) return ERROR_NOT_ENOUGH_MEMORY;
        for (size_t c : pcols) {
            if (t->cols[c].type & T_KEY) {
                if (!out.append("\t", 1) || !append_cp(t->cols[c].name, db->codepage, false))
                    return ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        if (!out.append("\r\n", 2)) return ERROR_NOT_ENOUGH_MEMORY;

        /* Line 4+: rows */
        t->ensure_sorted(db.get());
        for (const auto &r : t->rows) {
            if (r->temporary) continue;
            for (size_t i = 0; i < pcols.size(); i++) {
                if (i && !out.append("\t", 1)) return ERROR_NOT_ENOUGH_MEMORY;
                size_t c = pcols[i];
                int type = t->cols[c].type;
                const Field &f = r->v[c];
                if (f.null()) continue;
                if (is_binary(type)) {
                    ustr sn = db->binary_stream_name(*t, *r);
                    auto blob = db->stream(sn);
                    if (blob) {
                        /* Stage stream export for off-lock write to <folder>/<TableName>/<key>.ibd */
                        ustr key_part;
                        for (size_t k : pcols) {
                            if (t->cols[k].type & T_KEY) {
                                const ustr &ks = r->v[k].str();
                                size_t need = 0;
                                if (__builtin_add_overflow(key_part.size(), ks.size() + (key_part.empty() ? 0u : 1u), &need) ||
                                    !tt::try_str_reserve(key_part, need))
                                    return ERROR_NOT_ENOUGH_MEMORY;
                                if (!key_part.empty()) key_part.push_back(u'.');
                                key_part += ks;
                            }
                        }
                        ustr ibd_name;
                        size_t ibd_need = 0;
                        if (__builtin_add_overflow(key_part.size(), (size_t)4, &ibd_need) ||
                            !tt::try_str_reserve(ibd_name, ibd_need))
                            return ERROR_NOT_ENOUGH_MEMORY;
                        ibd_name = key_part;
                        ibd_name += u".ibd";
                        if (!is_safe_filename_component(key_part) || !is_safe_filename_component(ibd_name))
                            return E_FUNCTION_FAILED;
                        if (!append_cp(ibd_name, db->codepage, true)) return ERROR_NOT_ENOUGH_MEMORY;
                        if (!tt::try_vec_grow(pending_blobs, pending_blobs.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
                        pending_blobs.push_back({ std::move(blob), std::move(ibd_name) });
                    }
                } else if (is_string(type)) {
                    if (!append_cp(f.str(), db->codepage, true)) return ERROR_NOT_ENOUGH_MEMORY;
                } else {
                    char nbuf[32];
                    int n = snprintf(nbuf, sizeof nbuf, "%d", f.integer());
                    if (n > 0 && !out.append(nbuf, (size_t)n)) return ERROR_NOT_ENOUGH_MEMORY;
                }
            }
            if (!out.append("\r\n", 2)) return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    if (!pending_blobs.empty()) {
        ustr sub_win = join_win_path(folder, table_name);
        std::string sub_unix = unix_path(sub_win);
        if (!ensure_dir_unix(sub_unix)) return E_FUNCTION_FAILED;
        for (const auto &pb : pending_blobs) {
            std::string ibd_unix = unix_path(join_win_path(sub_win, pb.ibd_name));
            int bfd = -1;
            uint64_t bsz = 0;
            if (pb.blob->data.empty() && blob_fd_info(pb.blob.get(), &bfd, &bsz)) {
                if (!export_fd_blob_to_file(bfd, bsz, ibd_unix))
                    return E_FUNCTION_FAILED;
            } else if (tt_save_replace(ibd_unix.c_str(), pb.blob->data.data(), pb.blob->data.size())) {
                return E_FUNCTION_FAILED;
            }
        }
    }
    return tt_save_replace(unix_path(join_win_path(folder, filename)).c_str(), out.data() ? out.data() : "", out.size()) ? E_FUNCTION_FAILED : ERROR_SUCCESS;
}

UINT db_import_impl(DWORD hdb, const ustr &folder, const ustr &filename)
{
    Ptr<Database> db = get_obj<Database>(hdb, O_DB);
    if (!db) return ERROR_INVALID_HANDLE;
    if (folder.empty() || filename.empty()) return ERROR_INVALID_PARAMETER;
    if (!is_safe_filename_component(filename)) return E_FUNCTION_FAILED;

    tt::SysvScopedLock lock(db->lock);
    if (db->read_only) return E_FUNCTION_FAILED;

    std::string file_unix = unix_path(join_win_path(folder, filename));
    IdtLineReader rd;
    if (!rd.open_file(file_unix)) return E_FUNCTION_FAILED;
    UINT read_err = 0;
    std::vector<std::string> col_names, col_types, header_parts;
    if (!rd.next(&read_err)) return read_err ? read_err : E_FUNCTION_FAILED;
    col_names = split_tabs_buf(rd.line.data(), rd.line.size());
    if (!rd.next(&read_err)) return read_err ? read_err : E_FUNCTION_FAILED;
    col_types = split_tabs_buf(rd.line.data(), rd.line.size());
    if (!rd.next(&read_err)) return read_err ? read_err : E_FUNCTION_FAILED;
    header_parts = split_tabs_buf(rd.line.data(), rd.line.size());
    if (header_parts.empty()) return E_FUNCTION_FAILED;

    /* Handle _ForceCodepage special IDT */
    if (header_parts.size() >= 2 && header_parts[1] == "_ForceCodepage") {
        if (!is_all_digits(header_parts[0])) return E_FUNCTION_FAILED;
        unsigned long cp = strtoul(header_parts[0].c_str(), nullptr, 10);
        if (cp != 0) {
            typedef BOOL (WINAPI *ivcp_t)(UINT);
            auto ivcp = api<ivcp_t>("kernel32", "IsValidCodePage");
            if (ivcp && !ivcp((UINT)cp)) return E_FUNCTION_FAILED;
        }
        db->codepage = (UINT)cp;
        db->dirty = true;
        return ERROR_SUCCESS;
    }

    UINT cp = db->codepage;
    size_t tname_idx = 0;
    if (header_parts.size() >= 3 && is_all_digits(header_parts[0])) {
        cp = (UINT)strtoul(header_parts[0].c_str(), nullptr, 10);
        if (!db->codepage && cp) db->codepage = cp;
        tname_idx = 1;
    }
    ustr table_name = cp_decode(header_parts[tname_idx], cp);
    /* Handle _SummaryInformation special IDT */
    if (table_name == u"_SummaryInformation") {
        std::map<UINT, SummaryInfo::Prop> parsed;
        while (rd.next(&read_err)) {
            if (rd.line.size() == 0) continue;
            auto fields = split_tabs_buf(rd.line.data(), rd.line.size());
            if (fields.size() != 2) return E_FUNCTION_FAILED;
            int pid = 0;
            if (!stoi_strict(cp_decode(fields[0], cp), pid) || pid < 1 || pid > 19) return E_FUNCTION_FAILED;
            std::string val = idt_unescape(fields[1]);
            SummaryInfo::Prop sp;
            if (pid == 1) {
                int v = 0; if (!stoi_strict(cp_decode(val, cp), v)) return E_FUNCTION_FAILED;
                sp.type = 2 /* VT_I2 */; sp.i = (int16_t)v;
            } else if (pid == 14 || pid == 15 || pid == 16 || pid == 19) {
                int v = 0; if (!stoi_strict(cp_decode(val, cp), v)) return E_FUNCTION_FAILED;
                sp.type = 3 /* VT_I4 */; sp.i = v;
            } else if (pid >= 10 && pid <= 13) {
                struct ST { WORD y, m, dow, d, h, mi, s, ms; } st{};
                unsigned y = 0, mo = 0, da = 0, hr = 0, mi = 0, sc = 0;
                if (sscanf(val.c_str(), "%u/%u/%u %u:%u:%u", &y, &mo, &da, &hr, &mi, &sc) != 6) return E_FUNCTION_FAILED;
                st.y = (WORD)y; st.m = (WORD)mo; st.d = (WORD)da; st.h = (WORD)hr; st.mi = (WORD)mi; st.s = (WORD)sc;
                DWORD ft[2] = { 0, 0 };
                typedef BOOL (WINAPI *st2ft_t)(const void *, void *);
                auto st2ft = api<st2ft_t>("kernel32", "SystemTimeToFileTime");
                if (!st2ft || !st2ft(&st, ft)) return E_FUNCTION_FAILED;
                sp.type = 64 /* VT_FILETIME */;
                sp.ft = (uint64_t)ft[0] | ((uint64_t)ft[1] << 32);
            } else {
                sp.type = 30 /* VT_LPSTR */; sp.s = val;
            }
            parsed[(UINT)pid] = std::move(sp);
        }
        if (read_err) return read_err;
        if (!db->suminfo) {
            db->suminfo = tt::try_make_shared<SummaryInfo>();
            if (!db->suminfo) return ERROR_NOT_ENOUGH_MEMORY;
        }
        db->suminfo->props.swap(parsed);
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    if (!is_safe_table_name(table_name)) return E_FUNCTION_FAILED;

    std::set<ustr> key_names;
    for (size_t i = tname_idx + 1; i < header_parts.size(); i++) {
        if (!header_parts[i].empty()) key_names.insert(cp_decode(header_parts[i], cp));
    }
    if (key_names.empty()) return E_FUNCTION_FAILED;

    if (col_names.empty() || col_names.size() != col_types.size() || col_names.size() > 32)
        return E_FUNCTION_FAILED;

    std::unique_ptr<Table> nt(new (std::nothrow) Table());
    if (!nt) return ERROR_NOT_ENOUGH_MEMORY;
    nt->name = table_name;
    std::set<ustr> seen_cols;
    for (size_t i = 0; i < col_names.size(); i++) {
        Column c;
        c.name = cp_decode(col_names[i], cp);
        if (c.name.empty() || !seen_cols.insert(c.name).second || !parse_idt_type(col_types[i], c.type))
            return E_FUNCTION_FAILED;
        if (key_names.count(c.name)) c.type |= T_KEY;
        nt->cols.push_back(std::move(c));
    }
    if (nt->nkeys() == 0) return E_FUNCTION_FAILED;

    std::vector<std::pair<ustr, std::shared_ptr<Blob>>> pending_streams;
    ustr file_stem = filename;
    size_t dot = file_stem.rfind(u'.');
    if (dot != ustr::npos && dot > 0) file_stem.resize(dot);
    while (rd.next(&read_err)) {
        if (rd.line.size() == 0) continue;
        auto fields = split_tabs_buf(rd.line.data(), rd.line.size());
        if (fields.size() != nt->cols.size()) return E_FUNCTION_FAILED;
        auto row = tt::try_make_shared<Row>();
        if (!row) return ERROR_NOT_ENOUGH_MEMORY;
        row->v.resize(nt->cols.size());
        for (size_t c = 0; c < nt->cols.size(); c++) {
            int type = nt->cols[c].type;
            if (fields[c].empty()) {
                if (!(type & T_NULLABLE)) return E_FUNCTION_FAILED;
                continue;
            }
            if (is_binary(type)) {
                ustr fname = cp_decode(idt_unescape(fields[c]), cp);
                if (!is_safe_filename_component(fname)) return E_FUNCTION_FAILED;
                UINT serr = E_FUNCTION_FAILED;
                std::string p0 = unix_path(join_win_path(join_win_path(folder, file_stem), fname));
                std::string p1 = unix_path(join_win_path(join_win_path(folder, table_name), fname));
                std::string p2 = unix_path(join_win_path(folder, fname));
                auto b = load_unix_stream_blob(p0, &serr);
                if (!b && serr != ERROR_NOT_ENOUGH_MEMORY) b = load_unix_stream_blob(p1, &serr);
                if (!b && serr != ERROR_NOT_ENOUGH_MEMORY) b = load_unix_stream_blob(p2, &serr);
                if (!b) return serr;
                /* Store placeholder; stream name uses primary keys (resolved right after loop) */
                row->v[c] = Field::of(fname);
                pending_streams.push_back({ ustr(), b });
            } else if (is_string(type)) {
                row->v[c] = Field::of(cp_decode(idt_unescape(fields[c]), cp));
            } else {
                ustr ns = cp_decode(fields[c], cp);
                int iv = 0;
                if (!stoi_strict(ns, iv)) return E_FUNCTION_FAILED;
                row->v[c] = Field::of(iv);
            }
        }
        /* Reject duplicate primary keys in imported IDT */
        std::vector<Field> row_keys;
        for (size_t c = 0; c < nt->cols.size(); c++) {
            if (nt->cols[c].type & T_KEY) row_keys.push_back(row->v[c]);
        }
        if (nt->find(row_keys) != nullptr) return E_FUNCTION_FAILED;
        /* Resolve binary stream names now that all primary key fields are populated */
        size_t sidx = pending_streams.size();
        for (size_t c = nt->cols.size(); c-- > 0;) {
            if (is_binary(nt->cols[c].type) && !row->v[c].null()) {
                ustr sn = db->binary_stream_name(*nt, *row);
                row->v[c] = Field::of(sn);
                if (sidx > 0) pending_streams[--sidx].first = sn;
            }
        }
        nt->add_row_bulk(row);
    }
    if (read_err) return read_err;
    nt->finish_bulk_rows();

    /* Commit imported table into database (replacing existing table of same name if present) */
    bool existed = std::find(db->table_order.begin(), db->table_order.end(), table_name) != db->table_order.end();
    if (!existed) db->table_order.push_back(table_name);
    db->columns[table_name] = nt->cols;
    db->tstream_index.erase(table_name);
    db->tables[table_name] = std::move(nt);
    for (auto &ps : pending_streams) {
        if (!ps.first.empty()) db->set_stream(ps.first, ps.second);
    }
    db->dirty = true;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ Database Merge */

bool field_equal(const Field &a, const Field &b, int type)
{
    if (a.null() != b.null()) return false;
    if (a.null()) return true;
    if (is_string(type)) return a.str() == b.str();
    return a.integer() == b.integer();
}

UINT db_merge_impl(DWORD hdb, DWORD hmerge, const ustr *err_table)
{
    Ptr<Database> dst = get_obj<Database>(hdb, O_DB);
    Ptr<Database> src = get_obj<Database>(hmerge, O_DB);
    if (!dst || !src) return ERROR_INVALID_HANDLE;
    if (err_table && err_table->empty()) return E_INVALID_TABLE;

    DualDbLock lock(dst.get(), src.get());
    if (dst->read_only) return E_FUNCTION_FAILED;
    if (dst.get() == src.get()) return ERROR_SUCCESS;

    /* Read-only schema pre-check across all source tables so mismatch leaves dst untouched */
    for (const ustr &tname : src->table_order) {
        Table *st = src->table(tname);
        if (!st || st->temporary) continue;
        Table *dt = dst->table(tname);
        if (!dt) continue;
        std::vector<size_t> scols, dcols;
        for (size_t c = 0; c < st->cols.size(); c++) if (!(st->cols[c].type & T_TEMPORARY)) scols.push_back(c);
        for (size_t c = 0; c < dt->cols.size(); c++) if (!(dt->cols[c].type & T_TEMPORARY)) dcols.push_back(c);
        size_t snk = 0, dnk = 0;
        for (size_t c : scols) if (st->cols[c].type & T_KEY) snk++;
        for (size_t c : dcols) if (dt->cols[c].type & T_KEY) dnk++;
        if (snk != dnk) return E_DATATYPE_MISMATCH;
        size_t common = std::min(scols.size(), dcols.size());
        for (size_t i = 0; i < common; i++) {
            const Column &sc = st->cols[scols[i]], &dc = dt->cols[dcols[i]];
            if (sc.name != dc.name || ((sc.type & T_KEY) != (dc.type & T_KEY)) ||
                (is_binary(sc.type) != is_binary(dc.type)) || (is_string(sc.type) != is_string(dc.type)))
                return E_DATATYPE_MISMATCH;
            if (!is_binary(sc.type) && !is_string(sc.type) && (((sc.type & 0xFF) <= 2) != ((dc.type & 0xFF) <= 2)))
                return E_DATATYPE_MISMATCH;
        }
        for (size_t i = scols.size(); i < dcols.size(); i++)
            if (!(dt->cols[dcols[i]].type & T_NULLABLE)) return E_DATATYPE_MISMATCH;
    }

    std::vector<std::pair<ustr, int>> conflicts;

    for (const ustr &tname : src->table_order) {
        Table *st = src->table(tname);
        if (!st || st->temporary) continue;
        st->ensure_sorted(src.get());

        std::vector<size_t> scols;
        for (size_t c = 0; c < st->cols.size(); c++) {
            if (!(st->cols[c].type & T_TEMPORARY)) scols.push_back(c);
        }
        Table *dt = dst->table(tname);
        if (!dt) {
            /* New table: copy schema and all persistent rows */
            std::unique_ptr<Table> nt(new (std::nothrow) Table());
            if (!nt) return ERROR_NOT_ENOUGH_MEMORY;
            nt->name = tname;
            for (size_t c : scols) nt->cols.push_back(st->cols[c]);
            for (const auto &sr : st->rows) {
                if (sr->temporary) continue;
                auto nr = tt::try_make_shared<Row>();
                if (!nr) return ERROR_NOT_ENOUGH_MEMORY;
                nr->v.resize(scols.size());
                for (size_t i = 0; i < scols.size(); i++) nr->v[i] = sr->v[scols[i]];
                for (size_t i = 0; i < scols.size(); i++) {
                    if (is_binary(nt->cols[i].type) && !nr->v[i].null()) {
                        ustr sn = src->binary_stream_name(*st, *sr);
                        auto blob = src->stream(sn);
                        if (blob) {
                            auto nb = tt::try_make_shared<Blob>(*blob);
                            if (!nb) return ERROR_NOT_ENOUGH_MEMORY;
                            dst->set_stream(sn, nb);
                        }
                    }
                }
                nt->add_row(nr);
            }
            dst->table_order.push_back(tname);
            dst->columns[tname] = nt->cols;
            dst->tables[tname] = std::move(nt);
            dst->dirty = true;
            continue;
        }

        /* Existing table: check schema compatibility on common column prefix and PK count */
        std::vector<size_t> dcols;
        for (size_t c = 0; c < dt->cols.size(); c++) {
            if (!(dt->cols[c].type & T_TEMPORARY)) dcols.push_back(c);
        }
        size_t snk = 0, dnk = 0;
        for (size_t c : scols) if (st->cols[c].type & T_KEY) snk++;
        for (size_t c : dcols) if (dt->cols[c].type & T_KEY) dnk++;
        size_t common = std::min(scols.size(), dcols.size());
        bool schema_ok = (snk == dnk);
        for (size_t i = 0; schema_ok && i < common; i++) {
            const Column &sc = st->cols[scols[i]], &dc = dt->cols[dcols[i]];
            if (sc.name != dc.name || ((sc.type & T_KEY) != (dc.type & T_KEY)) ||
                (is_binary(sc.type) != is_binary(dc.type)) || (is_string(sc.type) != is_string(dc.type)))
                schema_ok = false;
        }
        if (!schema_ok) return E_DATATYPE_MISMATCH;

        int row_conflicts = 0;
        for (const auto &sr : st->rows) {
            if (sr->temporary) continue;
            std::vector<Field> keys;
            for (size_t c : scols) if (st->cols[c].type & T_KEY) keys.push_back(sr->v[c]);
            auto existing = dt->find(keys);
            if (!existing) {
                auto nr = tt::try_make_shared<Row>();
                if (!nr) return ERROR_NOT_ENOUGH_MEMORY;
                nr->v.resize(dt->cols.size());
                for (size_t i = 0; i < common; i++) nr->v[dcols[i]] = sr->v[scols[i]];
                for (size_t i = 0; i < common; i++) {
                    if (is_binary(dt->cols[dcols[i]].type) && !nr->v[dcols[i]].null()) {
                        ustr sn = src->binary_stream_name(*st, *sr);
                        auto blob = src->stream(sn);
                        if (blob) {
                            auto nb = tt::try_make_shared<Blob>(*blob);
                            if (!nb) return ERROR_NOT_ENOUGH_MEMORY;
                            dst->set_stream(sn, nb);
                        }
                    }
                }
                dt->add_row(nr);
                dst->dirty = true;
            } else {
                bool same = true;
                for (size_t i = 0; i < common; i++) {
                    if (st->cols[scols[i]].type & T_KEY) continue;
                    if (!field_equal(sr->v[scols[i]], existing->v[dcols[i]], st->cols[scols[i]].type)) {
                        same = false;
                        break;
                    }
                }
                if (!same) row_conflicts++;
            }
        }
        if (row_conflicts > 0) conflicts.push_back({ tname, row_conflicts });
    }

    if (!conflicts.empty()) {
        if (err_table && !err_table->empty()) {
            Table *et = dst->table(*err_table);
            if (!et) {
                std::unique_ptr<Table> nt(new (std::nothrow) Table());
                if (!nt) return ERROR_NOT_ENOUGH_MEMORY;
                nt->name = *err_table;
                nt->temporary = true;
                nt->hold = 1;
                nt->cols = {
                    { u"Table", T_VALID | T_STRING | T_KEY | 255 },
                    { u"NumRowMergeConflicts", T_VALID | T_SHORT | 2 }
                };
                et = nt.get();
                dst->tables[*err_table] = std::move(nt);
            }
            for (const auto &cf : conflicts) {
                std::vector<Field> k = { Field::of(cf.first) };
                auto ex = et->find(k);
                if (ex && ex->v.size() >= 2) {
                    ex->v[1] = Field::of(cf.second);
                } else {
                    auto r = tt::try_make_shared<Row>();
                    if (!r) return ERROR_NOT_ENOUGH_MEMORY;
                    r->temporary = true;
                    r->v = { Field::of(cf.first), Field::of(cf.second) };
                    et->add_row(r);
                }
            }
        }
        return E_FUNCTION_FAILED;
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ Transform Generation & SummaryInfo */

static void xput16(std::vector<uint8_t> &b, uint32_t v)
{
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
}
static void xput32(std::vector<uint8_t> &b, uint32_t v)
{
    for (int i = 0; i < 4; i++) b.push_back((uint8_t)((v >> (i * 8)) & 0xFF));
}

ustr db_get_prop_locked(Database *db, const ustr &prop)
{
    Table *pt = db->table(u"Property");
    if (!pt) return ustr();
    int pc = pt->col(u"Property"), vc = pt->col(u"Value");
    if (pc < 0 || vc < 0) return ustr();
    for (const auto &r : pt->rows) {
        if (!r->temporary && r->v[(size_t)pc].str() == prop) return r->v[(size_t)vc].str();
    }
    return ustr();
}

UINT db_generate_transform_impl(DWORD hmod, DWORD href, const ustr *xform_path, int r1, int r2)
{
    Ptr<Database> mod = get_obj<Database>(hmod, O_DB);
    Ptr<Database> ref = get_obj<Database>(href, O_DB);
    if (!mod || !ref) return ERROR_INVALID_HANDLE;
    if (r1 != 0 || r2 != 0) return ERROR_INVALID_PARAMETER;

    DualDbLock lock(mod.get(), ref.get());

    struct RecOp {
        uint16_t mask;
        std::vector<Field> fields;
    };
    std::map<ustr, std::vector<RecOp>> table_ops;
    std::vector<RecOp> tables_ops, columns_ops;
    std::map<ustr, std::vector<uint8_t>> binary_streams;
    bool has_diff = false;

    std::set<ustr> ref_tables(ref->table_order.begin(), ref->table_order.end());
    std::set<ustr> mod_tables(mod->table_order.begin(), mod->table_order.end());

    /* Deleted tables */
    for (const ustr &tn : ref->table_order) {
        if (!mod_tables.count(tn)) {
            tables_ops.push_back({ 0x0000, { Field::of(tn) } });
            has_diff = true;
        }
    }
    /* Added tables + their columns */
    for (const ustr &tn : mod->table_order) {
        if (!ref_tables.count(tn)) {
            Table *mt = mod->table(tn);
            if (!mt || mt->temporary) continue;
            tables_ops.push_back({ (uint16_t)(0x0001u | (1u << 8)), { Field::of(tn) } });
            int col_num = 1;
            for (const Column &c : mt->cols) {
                if (c.type & T_TEMPORARY) continue;
                columns_ops.push_back({ (uint16_t)(0x0001u | (4u << 8)),
                                        { Field::of(tn), Field::of(col_num++), Field::of(c.name), Field::of(c.type) } });
            }
            has_diff = true;
        }
    }

    /* Row differences per persistent table in mod */
    for (const ustr &tn : mod->table_order) {
        Table *mt = mod->table(tn);
        if (!mt || mt->temporary) continue;
        std::vector<size_t> mcols;
        for (size_t c = 0; c < mt->cols.size(); c++) if (!(mt->cols[c].type & T_TEMPORARY)) mcols.push_back(c);

        Table *rt = ref_tables.count(tn) ? ref->table(tn) : nullptr;
        std::vector<size_t> rcols;
        if (rt) {
            for (size_t c = 0; c < rt->cols.size(); c++) if (!(rt->cols[c].type & T_TEMPORARY)) rcols.push_back(c);
            /* Added trailing columns to an existing table */
            if (mcols.size() > rcols.size()) {
                for (size_t i = rcols.size(); i < mcols.size(); i++) {
                    const Column &c = mt->cols[mcols[i]];
                    columns_ops.push_back({ (uint16_t)(0x0001u | (4u << 8)),
                                            { Field::of(tn), Field::of((int)i + 1), Field::of(c.name), Field::of(c.type) } });
                    has_diff = true;
                }
            }
        }

        auto &ops = table_ops[tn];
        /* Deleted rows (in ref but not mod) */
        if (rt) {
            rt->ensure_sorted(ref.get());
            for (const auto &rr : rt->rows) {
                if (rr->temporary) continue;
                std::vector<Field> keys;
                for (size_t c : rcols) if (rt->cols[c].type & T_KEY) keys.push_back(rr->v[c]);
                if (!mt->find(keys)) {
                    std::vector<Field> f(mcols.size());
                    size_t ki = 0;
                    for (size_t i = 0; i < mcols.size(); i++) {
                        if ((mt->cols[mcols[i]].type & T_KEY) && ki < keys.size()) f[i] = keys[ki++];
                    }
                    ops.push_back({ 0x0000, std::move(f) });
                    has_diff = true;
                }
            }
        }
        /* Inserted or updated rows */
        mt->ensure_sorted(mod.get());
        for (const auto &mr : mt->rows) {
            if (mr->temporary) continue;
            std::vector<Field> keys;
            for (size_t c : mcols) if (mt->cols[c].type & T_KEY) keys.push_back(mr->v[c]);
            std::shared_ptr<Row> rr = rt ? rt->find(keys) : nullptr;
            if (!rr) {
                std::vector<Field> f(mcols.size());
                for (size_t i = 0; i < mcols.size(); i++) f[i] = mr->v[mcols[i]];
                for (size_t i = 0; i < mcols.size(); i++) {
                    if (is_binary(mt->cols[mcols[i]].type) && !f[i].null()) {
                        ustr sn = mod->binary_stream_name(*mt, *mr);
                        if (auto b = mod->stream(sn)) binary_streams[sn] = b->data;
                    }
                }
                ops.push_back({ (uint16_t)(0x0001u | ((mcols.size() & 0xFFu) << 8)), std::move(f) });
                has_diff = true;
            } else {
                uint16_t umask = 0;
                bool need_replace = false;
                std::vector<Field> f(mcols.size());
                for (size_t i = 0; i < mcols.size(); i++) {
                    f[i] = mr->v[mcols[i]];
                    if (mt->cols[mcols[i]].type & T_KEY) continue;
                    bool diff = (i >= rcols.size()) || !field_equal(mr->v[mcols[i]], rr->v[rcols[i]], mt->cols[mcols[i]].type);
                    if (diff) {
                        if (i == 0 || i >= 16) need_replace = true;
                        else umask |= (uint16_t)(1u << i);
                        if (is_binary(mt->cols[mcols[i]].type) && !f[i].null()) {
                            ustr sn = mod->binary_stream_name(*mt, *mr);
                            if (auto b = mod->stream(sn)) binary_streams[sn] = b->data;
                        }
                    }
                }
                if (need_replace) {
                    std::vector<Field> kf(mcols.size());
                    for (size_t i = 0; i < mcols.size(); i++) if (mt->cols[mcols[i]].type & T_KEY) kf[i] = f[i];
                    ops.push_back({ 0x0000, std::move(kf) });
                    ops.push_back({ (uint16_t)(0x0001u | ((mcols.size() & 0xFFu) << 8)), std::move(f) });
                    has_diff = true;
                } else if (umask) {
                    ops.push_back({ umask, std::move(f) });
                    has_diff = true;
                }
            }
        }
    }

    if (!has_diff) return ERR_NO_DATA;
    if (!xform_path) return ERROR_SUCCESS;
    if (xform_path->empty()) return ERROR_INVALID_PARAMETER;

    if (unix_path(*xform_path).empty()) return E_OPEN_FAILED;

    /* Build transform string pool */
    UINT cp = mod->codepage ? mod->codepage : ref->codepage;
    std::unordered_map<ustr, uint32_t> sids;
    std::vector<ustr> pool(1);
    std::vector<uint32_t> refs(1);
    auto add_str = [&](const ustr &s) -> uint32_t {
        if (s.empty()) return 0;
        auto it = sids.find(s);
        if (it != sids.end()) { refs[it->second]++; return it->second; }
        uint32_t id = (uint32_t)pool.size();
        sids[s] = id; pool.push_back(s); refs.push_back(1);
        return id;
    };

    /* Pass 1: collect strings from all emitted records */
    for (const auto &op : tables_ops) add_str(op.fields[0].str());
    for (const auto &op : columns_ops) { add_str(op.fields[0].str()); add_str(op.fields[2].str()); }
    for (const auto &kv : table_ops) {
        if (kv.second.empty()) continue;
        Table *mt = mod->table(kv.first);
        std::vector<Column> pcols;
        for (const Column &c : mt->cols) if (!(c.type & T_TEMPORARY)) pcols.push_back(c);
        for (const auto &op : kv.second) {
            size_t ncols = (op.mask & 1) ? (op.mask >> 8) : pcols.size();
            for (size_t i = 0; i < ncols && i < pcols.size(); i++) {
                bool present = (op.mask & 1) || (pcols[i].type & T_KEY) || (i < 16 && ((op.mask >> i) & 1));
                if (present && is_string(pcols[i].type) && !is_binary(pcols[i].type))
                    add_str(op.fields[i].str());
            }
        }
    }

    bool lr = pool.size() > 0xFFFF;
    size_t refsz = lr ? 3 : 2;
    auto put_ref = [&](std::vector<uint8_t> &b, uint32_t id) {
        b.push_back((uint8_t)id); b.push_back((uint8_t)(id >> 8));
        if (refsz == 3) b.push_back((uint8_t)(id >> 16));
    };
    auto look_str = [&](const ustr &s) -> uint32_t {
        if (s.empty()) return 0;
        auto it = sids.find(s);
        return it == sids.end() ? 0 : it->second;
    };
    auto encode_ops = [&](const std::vector<Column> &cols, const std::vector<RecOp> &ops) -> std::vector<uint8_t> {
        std::vector<uint8_t> b;
        for (const auto &op : ops) {
            xput16(b, op.mask);
            size_t ncols = (op.mask & 1) ? (op.mask >> 8) : cols.size();
            for (size_t i = 0; i < ncols && i < cols.size(); i++) {
                bool present = (op.mask & 1) || (cols[i].type & T_KEY) || (i < 16 && ((op.mask >> i) & 1));
                if (!present) continue;
                int type = cols[i].type;
                const Field &f = op.fields[i];
                if (is_binary(type)) xput16(b, f.null() ? 0 : (0x8000u + 1u));
                else if (is_string(type)) put_ref(b, look_str(f.str()));
                else if ((type & 0xFF) <= 2) xput16(b, f.null() ? 0 : (uint32_t)(f.integer() + 0x8000) & 0xFFFF);
                else xput32(b, f.null() ? 0 : (uint32_t)f.integer() ^ 0x80000000u);
            }
        }
        return b;
    };

    std::vector<std::pair<ustr, std::vector<uint8_t>>> out_streams;
    if (!tables_ops.empty()) {
        std::vector<Column> tcols = { { u"Name", T_VALID | T_STRING | T_KEY | 64 } };
        out_streams.push_back({ stream_encode(u"_Tables", true), encode_ops(tcols, tables_ops) });
    }
    if (!columns_ops.empty()) {
        std::vector<Column> ccols = {
            { u"Table", T_VALID | T_STRING | T_KEY | 64 }, { u"Number", T_VALID | T_KEY | 2 },
            { u"Name", T_VALID | T_STRING | 64 }, { u"Type", T_VALID | 2 }
        };
        out_streams.push_back({ stream_encode(u"_Columns", true), encode_ops(ccols, columns_ops) });
    }
    for (const auto &kv : table_ops) {
        if (kv.second.empty()) continue;
        Table *mt = mod->table(kv.first);
        std::vector<Column> pcols;
        for (const Column &c : mt->cols) if (!(c.type & T_TEMPORARY)) pcols.push_back(c);
        out_streams.push_back({ stream_encode(kv.first, true), encode_ops(pcols, kv.second) });
    }
    {
        std::vector<uint8_t> p, d;
        xput32(p, cp | (lr ? 0x80000000u : 0));
        for (size_t i = 1; i < pool.size(); i++) {
            std::string e = cp_encode(pool[i], cp);
            if (e.size() > 0xFFFF) {
                xput16(p, 0); xput16(p, refs[i] & 0xFFFF);
                xput16(p, (uint32_t)e.size() & 0xFFFF); xput16(p, (uint32_t)(e.size() >> 16));
            } else {
                xput16(p, (uint32_t)e.size()); xput16(p, refs[i] & 0xFFFF);
            }
            d.insert(d.end(), e.begin(), e.end());
        }
        out_streams.push_back({ stream_encode(u"_StringPool", true), std::move(p) });
        out_streams.push_back({ stream_encode(u"_StringData", true), std::move(d) });
    }
    for (const auto &kv : binary_streams) {
        out_streams.push_back({ stream_encode(kv.first, false), kv.second });
    }

    std::vector<std::pair<ustr, const std::vector<uint8_t> *>> list;
    for (const auto &s : out_streams) list.push_back({ s.first, &s.second });
    return storage_write(*xform_path, list, CLSID_MSI_TRANSFORM) ? ERROR_SUCCESS : E_FUNCTION_FAILED;
}

UINT create_transform_suminfo_impl(DWORD hmod, DWORD href, const ustr &xform_path, int err_conds, int validation)
{
    if (xform_path.empty()) return ERROR_INVALID_PARAMETER;
    Ptr<Database> mod = get_obj<Database>(hmod, O_DB);
    Ptr<Database> ref = get_obj<Database>(href, O_DB);
    if (!mod || !ref) return ERROR_INVALID_HANDLE;

    DualDbLock lock(mod.get(), ref.get());

    std::string upath = unix_path(xform_path);
    if (upath.empty()) return E_OPEN_FAILED;

    Storage stg;
    if (!stg.open(upath.c_str())) return E_OPEN_FAILED;

    /* Preserve all existing streams except \005SummaryInformation */
    std::vector<std::pair<ustr, std::vector<uint8_t>>> streams;
    for (uint32_t idx : stg.root_children()) {
        if (stg.dir[idx].type != 2) continue;
        const ustr &raw_name = stg.dir[idx].name;
        if (raw_name == SUMINFO_STREAM) continue;
        std::vector<uint8_t> bytes;
        if (stg.read_stream(idx, bytes)) streams.push_back({ raw_name, std::move(bytes) });
    }

    SummaryInfo si;
    auto set_str = [&](UINT pid, const ustr &v) {
        SummaryInfo::Prop p;
        p.type = 30; /* VT_LPSTR */
        p.s = cp_encode(v, 1252);
        si.props[pid] = std::move(p);
    };
    auto set_i4 = [&](UINT pid, int v) {
        SummaryInfo::Prop p;
        p.type = 3; /* VT_I4 */
        p.i = v;
        si.props[pid] = std::move(p);
    };

    ustr ref_code = db_get_prop_locked(ref.get(), u"ProductCode");
    ustr ref_ver  = db_get_prop_locked(ref.get(), u"ProductVersion");
    ustr mod_code = db_get_prop_locked(mod.get(), u"ProductCode");
    ustr mod_ver  = db_get_prop_locked(mod.get(), u"ProductVersion");
    ustr ref_upg  = db_get_prop_locked(ref.get(), u"UpgradeCode");
    ustr ref_tmpl = ref->suminfo ? ref->suminfo->str(7) : ustr();
    if (ref_tmpl.empty()) ref_tmpl = u"Intel;1033";

    set_str(2, u"Transform");
    set_str(7, ref_tmpl);
    set_str(9, ref_code + ref_ver + u";" + mod_code + mod_ver + u";" + ref_upg);
    set_i4(14, 200);
    /* Upper word = MSITRANSFORM_VALIDATE_*, lower word = MSITRANSFORM_ERROR_* (matches msi_patch.cpp) */
    set_i4(16, (int)((((uint32_t)validation & 0xFFFFu) << 16) | ((uint32_t)err_conds & 0xFFFFu)));
    set_i4(19, 0);

    streams.push_back({ SUMINFO_STREAM, si.save() });

    std::vector<std::pair<ustr, const std::vector<uint8_t> *>> list;
    for (const auto &s : streams) list.push_back({ s.first, &s.second });
    return storage_write(xform_path, list, CLSID_MSI_TRANSFORM) ? ERROR_SUCCESS : E_FUNCTION_FAILED;
}

/* ------------------------------------------------------------------ UI Preview */

struct Preview : Obj {
    Ptr<Database> db;
    ustr dialog;
    ustr control;
    ustr billboard;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    Preview() : Obj(O_PREVIEW) {}
    ~Preview() override { pthread_mutex_destroy(&lock); }
};

UINT preview_dialog_impl(DWORD hprev, const ustr *dlg_name)
{
    Ptr<Preview> pv = get_obj<Preview>(hprev, O_PREVIEW);
    if (!pv) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock l(pv->lock);
    if (!dlg_name || dlg_name->empty()) {
        pv->dialog.clear();
        pv->control.clear();
        pv->billboard.clear();
        return ERROR_SUCCESS;
    }
    /* Verify dialog exists in the database's Dialog table */
    tt::SysvScopedLock dl(pv->db->lock);
    Table *dt = pv->db->table(u"Dialog");
    if (!dt) return E_FUNCTION_FAILED;
    int col = dt->col(u"Dialog");
    if (col < 0) return E_FUNCTION_FAILED;
    bool found = false;
    for (const auto &r : dt->rows) {
        if (!r->temporary && r->v[(size_t)col].str() == *dlg_name) { found = true; break; }
    }
    if (!found) return E_FUNCTION_FAILED;
    pv->dialog = *dlg_name;
    pv->control.clear();
    pv->billboard.clear();
    return ERROR_SUCCESS;
}

UINT preview_billboard_impl(DWORD hprev, const ustr &ctrl, const ustr *bb)
{
    Ptr<Preview> pv = get_obj<Preview>(hprev, O_PREVIEW);
    if (!pv) return ERROR_INVALID_HANDLE;
    if (ctrl.empty()) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock l(pv->lock);
    if (pv->dialog.empty()) return E_INVALID_HANDLE_STATE;
    if (!bb || bb->empty()) {
        pv->control.clear();
        pv->billboard.clear();
        return ERROR_SUCCESS;
    }
    tt::SysvScopedLock dl(pv->db->lock);
    Table *bt = pv->db->table(u"Billboard");
    if (bt) {
        int col = bt->col(u"Billboard");
        if (col >= 0) {
            bool found = false;
            for (const auto &r : bt->rows) {
                if (!r->temporary && r->v[(size_t)col].str() == *bb) { found = true; break; }
            }
            if (!found) return E_FUNCTION_FAILED;
        }
    }
    pv->control = ctrl;
    pv->billboard = *bb;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ Multi-package Transactions */

HANDLE dup_event_handle(HANDLE ev)
{
    if (!ev) return nullptr;
    HANDLE me = (HANDLE)(intptr_t)-1;
    HANDLE dup = nullptr;
    if (!tt_duplicate_handle_internal(me, ev, me, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */)) return nullptr;
    return dup;
}

void close_win_handle(HANDLE h)
{
    if (!h) return;
    auto pClose = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (pClose) pClose(h);
}

struct Transaction : Obj {
    ustr name;
    DWORD attrs = 0;
    HANDLE owner_event = nullptr; /* our own duplicated handle, independent of caller's handle */
    bool active = true;
    Transaction() : Obj(O_TRANSACTION) {}
    ~Transaction() override { close_win_handle(owner_event); owner_event = nullptr; }
};

static pthread_mutex_t tx_lock = PTHREAD_MUTEX_INITIALIZER;
static Transaction *active_tx = nullptr; /* holds a ref while active */

UINT begin_tx_impl(const ustr &name, DWORD attrs, DWORD *ph_tx, HANDLE *ph_event)
{
    if (name.empty() || !ph_tx || !ph_event) return ERROR_INVALID_PARAMETER;
    DWORD zero_tx = 0;
    HANDLE null_ev = nullptr;
    if (!tt_mem_writable(ph_tx, sizeof(DWORD)) || !tt_mem_writable(ph_event, sizeof(HANDLE)) ||
        !tt_probe_poke_copy(ph_tx, &zero_tx, sizeof(DWORD)) ||
        !tt_probe_poke_copy(ph_event, &null_ev, sizeof(HANDLE)))
        return ERROR_INVALID_PARAMETER;

    DWORD h = 0;
    HANDLE ev = nullptr;
    tt::Ref ev_ref;
    Ptr<Transaction> created;
    {
        tt::SysvScopedLock l(tx_lock);
        if (active_tx) return E_INSTALL_ALREADY_RUNNING;

        typedef HANDLE (WINAPI *cev_t)(void *, BOOL, BOOL, const WCHAR *);
        auto create_ev = api<cev_t>("kernel32", "CreateEventW");
        ev = create_ev ? create_ev(nullptr, TRUE, FALSE, nullptr) : nullptr;
        if (!ev) return E_CREATE_FAILED;
        ev_ref = tt::handle(ev, TT_OBJ_EVENT);
        HANDLE internal_ev = dup_event_handle(ev);
        if (!internal_ev) {
            l.unlock();
            if (ev_ref) tt_handle_close_if(ev, ev_ref.get());
            return E_CREATE_FAILED;
        }

        Transaction *tx = new (std::nothrow) Transaction();
        if (!tx) {
            l.unlock();
            close_win_handle(internal_ev);
            if (ev_ref) tt_handle_close_if(ev, ev_ref.get());
            return 14 /* ERROR_OUTOFMEMORY */;
        }
        created = Ptr<Transaction>(tx);
        tx->name = name;
        tx->attrs = attrs;
        tx->owner_event = internal_ev;
        tx->active = true;
        tx->add_ref();
        active_tx = tx;

        h = handle_new(tx);
    }
    if (!tt_probe_poke_copy(ph_event, &ev, sizeof(HANDLE)) ||
        !tt_probe_poke_copy(ph_tx, &h, sizeof(DWORD))) {
        (void)tt_probe_poke_copy(ph_event, &null_ev, sizeof(HANDLE));
        (void)tt_probe_poke_copy(ph_tx, &zero_tx, sizeof(DWORD));
        Transaction *drop = nullptr;
        HANDLE ev_to_close = nullptr;
        {
            tt::SysvScopedLock l(tx_lock);
            if (active_tx == created.get()) {
                active_tx->active = false;
                ev_to_close = std::exchange(active_tx->owner_event, nullptr);
                drop = std::exchange(active_tx, nullptr);
            }
        }
        close_win_handle(ev_to_close);
        if (drop) drop->release();
        handle_close(h);
        if (ev_ref) tt_handle_close_if(ev, ev_ref.get());
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ Authenticode Signature Verification */

#pragma pack(push, 8)
struct WT_FILE_INFO {
    DWORD cbStruct;
    const WCHAR *pcwszFilePath;
    HANDLE hFile;
    const GUID *pgKnownSubject;
};
struct WT_DATA {
    DWORD cbStruct;
    void *pPolicyCallbackData;
    void *pSIPClientData;
    DWORD dwUIChoice;
    DWORD fdwRevocationChecks;
    DWORD dwUnionChoice;
    void *pChoice;
    DWORD dwStateAction;
    HANDLE hWVTStateData;
    WCHAR *pwszURLReference;
    DWORD dwProvFlags;
    DWORD dwUIContext;
    void *pSignatureSettings;
};
struct WT_PROV_CERT {
    DWORD cbStruct;
    const void *pCert;
};
#pragma pack(pop)

/* WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE} */
static const GUID WVT_ACTION_GENERIC_VERIFY_V2 = {
    0x00AAC56Bu, 0xCD44u, 0x11D0u, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE }
};

HRESULT get_file_sig_info_impl(const ustr &path, DWORD flags, const void **pp_cert, BYTE *hash_buf, DWORD *hash_len)
{
    if (path.empty() || !pp_cert || !tt_mem_writable(pp_cert, sizeof(const void *)))
        return (HRESULT)0x80070057u; /* E_INVALIDARG */
    if (hash_buf && (!hash_len || !tt_mem_writable(hash_len, sizeof(DWORD))))
        return (HRESULT)0x80070057u;
    if (hash_len && !tt_mem_writable(hash_len, sizeof(DWORD)))
        return (HRESULT)0x80070057u;
    if (flags & ~1u) /* MSI_INVALID_HASH_IS_FATAL = 1 */
        return (HRESULT)0x80070057u;
    const void *null_cert = nullptr;
    if (!tt_probe_poke_copy(pp_cert, &null_cert, sizeof(null_cert)))
        return (HRESULT)0x80070057u;

    std::string upath = unix_path(path);
    struct stat st;
    if (upath.empty() || stat(upath.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
        return (HRESULT)0x80092003u; /* CRYPT_E_FILE_ERROR */

    typedef LONG (WINAPI *wvt_t)(HWND, const GUID *, void *);
    typedef void *(WINAPI *pd_t)(HANDLE);
    typedef void *(WINAPI *sgnr_t)(void *, DWORD, BOOL, DWORD);
    typedef WT_PROV_CERT *(WINAPI *pcert_t)(void *, DWORD);
    typedef const void *(WINAPI *dup_t)(const void *);
    typedef BOOL (WINAPI *cfree_t)(const void *);
    typedef BOOL (WINAPI *cprop_t)(const void *, DWORD, void *, DWORD *);

    auto pWVT = api<wvt_t>("wintrust", "WinVerifyTrust");
    auto pPD = api<pd_t>("wintrust", "WTHelperProvDataFromStateData");
    auto pSgnr = api<sgnr_t>("wintrust", "WTHelperGetProvSignerFromChain");
    auto pPCert = api<pcert_t>("wintrust", "WTHelperGetProvCertFromChain");
    auto pDup = api<dup_t>("crypt32", "CertDuplicateCertificateContext");
    auto pFree = api<cfree_t>("crypt32", "CertFreeCertificateContext");
    auto pProp = api<cprop_t>("crypt32", "CertGetCertificateContextProperty");
    if (!pWVT || !pDup || !pFree) return (HRESULT)0x80004005u; /* E_FAIL */

    WT_FILE_INFO fi{};
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = wc(path);

    WT_DATA wtd{};
    wtd.cbStruct = sizeof wtd;
    wtd.dwUIChoice = 2;          /* WTD_UI_NONE */
    wtd.fdwRevocationChecks = 0; /* WTD_REVOKE_NONE */
    wtd.dwUnionChoice = 1;       /* WTD_CHOICE_FILE */
    wtd.pChoice = &fi;
    wtd.dwStateAction = 1;       /* WTD_STATEACTION_VERIFY */

    LONG vr = pWVT(nullptr, &WVT_ACTION_GENERIC_VERIFY_V2, &wtd);
    if (vr == (LONG)0x800B0003u /* TRUST_E_SUBJECT_FORM_UNKNOWN */)
        vr = (LONG)0x8007065Bu /* HRESULT_FROM_WIN32(ERROR_FUNCTION_FAILED) */;
    const void *signer_cert = nullptr;

    if (wtd.hWVTStateData && pPD && pSgnr && pPCert) {
        void *pd = pPD(wtd.hWVTStateData);
        if (pd) {
            void *sg = pSgnr(pd, 0, FALSE, 0);
            if (sg) {
                WT_PROV_CERT *pc = pPCert(sg, 0);
                if (pc && pc->pCert) signer_cert = pDup(pc->pCert);
            }
        }
    }

    if (wtd.hWVTStateData) {
        wtd.dwStateAction = 2; /* WTD_STATEACTION_CLOSE */
        pWVT(nullptr, &WVT_ACTION_GENERIC_VERIFY_V2, &wtd);
    }

    /* Fallback: extract signer cert directly via CryptQueryObject if present */
    if (!signer_cert && vr != (LONG)0x800B0100u /* TRUST_E_NOSIGNATURE */) {
        typedef BOOL (WINAPI *cqo_t)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, void **, void **, const void **);
        typedef const void *(WINAPI *enum_c_t)(void *, const void *);
        typedef BOOL (WINAPI *cs_t)(void *, DWORD);
        typedef BOOL (WINAPI *cm_t)(void *);
        auto pCQO = api<cqo_t>("crypt32", "CryptQueryObject");
        auto pEnum = api<enum_c_t>("crypt32", "CertEnumCertificatesInStore");
        auto pCloseStore = api<cs_t>("crypt32", "CertCloseStore");
        auto pCloseMsg = api<cm_t>("crypt32", "CryptMsgClose");
        if (pCQO && pEnum && pCloseStore && pCloseMsg) {
            void *store = nullptr, *msg = nullptr;
            if (pCQO(1 /* FILE */, wc(path), 1u << 10 /* PKCS7_SIGNED_EMBED */, 2 /* BINARY */, 0,
                     nullptr, nullptr, nullptr, &store, &msg, nullptr)) {
                if (store) {
                    const void *c = pEnum(store, nullptr);
                    if (c) { signer_cert = pDup(c); pFree(c); }
                    pCloseStore(store, 0);
                }
                if (msg) pCloseMsg(msg);
            }
        }
    }

    if (!signer_cert) {
        return vr ? (HRESULT)vr : (HRESULT)0x800B0100u; /* TRUST_E_NOSIGNATURE */
    }

    /* Handle TRUST_E_BAD_DIGEST (0x80096010) per MSI_INVALID_HASH_IS_FATAL (flag bit 1):
     * - If flag is set: fatal error, free cert and keep *pp_cert == nullptr.
     * - If flag is clear: non-fatal when retrieving cert/hash -> S_OK.
     * For any other WinVerifyTrust failure HRESULT, do not hand out an owning cert alongside FAILED(hr). */
    HRESULT out_hr = (HRESULT)vr;
    if (vr == (LONG)0x80096010u /* TRUST_E_BAD_DIGEST */) {
        if (flags & 1u) {
            pFree(signer_cert);
            return out_hr;
        }
        out_hr = 0; /* S_OK */
    } else if (out_hr < 0) {
        pFree(signer_cert);
        return out_hr;
    }

    if (hash_len && pProp) {
        DWORD need = 0;
        if (!pProp(signer_cert, 3 /* CERT_SHA1_HASH_PROP_ID */, nullptr, &need)) {
            pFree(signer_cert);
            return (HRESULT)0x80004005u;
        }
        if (!hash_buf) {
            if (!tt_probe_poke_copy(hash_len, &need, sizeof(DWORD))) {
                pFree(signer_cert);
                return (HRESULT)0x80070057u;
            }
        } else {
            DWORD avail = 0;
            if (!tt_probe_peek_copy(&avail, hash_len, sizeof(DWORD))) {
                pFree(signer_cert);
                return (HRESULT)0x80070057u;
            }
            if (avail < need) {
                (void)tt_probe_poke_copy(hash_len, &need, sizeof(DWORD));
                pFree(signer_cert);
                return (HRESULT)0x800700EAu; /* HRESULT_FROM_WIN32(ERROR_MORE_DATA) */
            }
            if (!tt_mem_writable(hash_buf, need)) {
                pFree(signer_cert);
                return (HRESULT)0x80070057u;
            }
            tt::TryBuf htmp;
            if (!htmp.resize(need)) {
                pFree(signer_cert);
                return (HRESULT)0x8007000Eu; /* E_OUTOFMEMORY */
            }
            DWORD got = need;
            if (!pProp(signer_cert, 3 /* CERT_SHA1_HASH_PROP_ID */, htmp.data(), &got)) {
                pFree(signer_cert);
                return (HRESULT)0x80004005u;
            }
            if ((got && !tt_probe_poke_copy(hash_buf, htmp.data(), got)) ||
                !tt_probe_poke_copy(hash_len, &got, sizeof(DWORD))) {
                pFree(signer_cert);
                return (HRESULT)0x80070057u;
            }
        }
    }

    if (!tt_probe_poke_copy(pp_cert, &signer_cert, sizeof(signer_cert))) {
        pFree(signer_cert);
        return (HRESULT)0x80070057u;
    }
    return out_hr;
}

} // namespace

/* ------------------------------------------------------------------ Win32 exports */

static bool restricted_ca_db(DWORD h)
{
    if (!in_custom_action()) return false;
    Ptr<Database> db = get_obj<Database>(h, O_DB);
    return db && db->pkg_props_cb;
}

static WINAPI UINT tt_MsiDatabaseExportW(DWORD hdb, const WCHAR *table, const WCHAR *folder, const WCHAR *file)
{
    if (!get_obj<Database>(hdb, O_DB) || restricted_ca_db(hdb)) return ERROR_INVALID_HANDLE;
    ustr t, f, fn;
    if (!probe_wstr(table, t) || !probe_wstr(folder, f) || !probe_wstr(file, fn))
        return ERROR_INVALID_PARAMETER;
    return db_export_impl(hdb, t, f, fn);
}
static WINAPI UINT tt_MsiDatabaseExportA(DWORD hdb, const char *table, const char *folder, const char *file)
{
    if (!get_obj<Database>(hdb, O_DB) || restricted_ca_db(hdb)) return ERROR_INVALID_HANDLE;
    std::string t, f, fn;
    if (!probe_astr(table, t) || !probe_astr(folder, f) || !probe_astr(file, fn))
        return ERROR_INVALID_PARAMETER;
    return db_export_impl(hdb, ansi_to_u16(t.c_str()), ansi_to_u16(f.c_str()), ansi_to_u16(fn.c_str()));
}

static WINAPI UINT tt_MsiDatabaseImportW(DWORD hdb, const WCHAR *folder, const WCHAR *file)
{
    if (!get_obj<Database>(hdb, O_DB) || restricted_ca_db(hdb)) return ERROR_INVALID_HANDLE;
    ustr f, fn;
    if (!probe_wstr(folder, f) || !probe_wstr(file, fn))
        return ERROR_INVALID_PARAMETER;
    return db_import_impl(hdb, f, fn);
}
static WINAPI UINT tt_MsiDatabaseImportA(DWORD hdb, const char *folder, const char *file)
{
    if (!get_obj<Database>(hdb, O_DB) || restricted_ca_db(hdb)) return ERROR_INVALID_HANDLE;
    std::string f, fn;
    if (!probe_astr(folder, f) || !probe_astr(file, fn))
        return ERROR_INVALID_PARAMETER;
    return db_import_impl(hdb, ansi_to_u16(f.c_str()), ansi_to_u16(fn.c_str()));
}

static WINAPI UINT tt_MsiDatabaseMergeW(DWORD hdb, DWORD hmerge, const WCHAR *err_table)
{
    if (!get_obj<Database>(hdb, O_DB) || !get_obj<Database>(hmerge, O_DB) || restricted_ca_db(hdb) || restricted_ca_db(hmerge)) return ERROR_INVALID_HANDLE;
    ustr et;
    if (err_table && !probe_wstr(err_table, et)) return ERROR_INVALID_PARAMETER;
    return db_merge_impl(hdb, hmerge, err_table ? &et : nullptr);
}
static WINAPI UINT tt_MsiDatabaseMergeA(DWORD hdb, DWORD hmerge, const char *err_table)
{
    if (!get_obj<Database>(hdb, O_DB) || !get_obj<Database>(hmerge, O_DB) || restricted_ca_db(hdb) || restricted_ca_db(hmerge)) return ERROR_INVALID_HANDLE;
    std::string et;
    if (err_table && !probe_astr(err_table, et)) return ERROR_INVALID_PARAMETER;
    ustr etw = err_table ? ansi_to_u16(et.c_str()) : ustr();
    return db_merge_impl(hdb, hmerge, err_table ? &etw : nullptr);
}

static WINAPI UINT tt_MsiDatabaseGenerateTransformW(DWORD hdb, DWORD href, const WCHAR *xform, int r1, int r2)
{
    if (!get_obj<Database>(hdb, O_DB) || !get_obj<Database>(href, O_DB) || restricted_ca_db(hdb) || restricted_ca_db(href)) return ERROR_INVALID_HANDLE;
    ustr x;
    if (xform && !probe_wstr(xform, x)) return ERROR_INVALID_PARAMETER;
    return db_generate_transform_impl(hdb, href, xform ? &x : nullptr, r1, r2);
}
static WINAPI UINT tt_MsiDatabaseGenerateTransformA(DWORD hdb, DWORD href, const char *xform, int r1, int r2)
{
    if (!get_obj<Database>(hdb, O_DB) || !get_obj<Database>(href, O_DB) || restricted_ca_db(hdb) || restricted_ca_db(href)) return ERROR_INVALID_HANDLE;
    std::string xa;
    if (xform && !probe_astr(xform, xa)) return ERROR_INVALID_PARAMETER;
    ustr x = xform ? ansi_to_u16(xa.c_str()) : ustr();
    return db_generate_transform_impl(hdb, href, xform ? &x : nullptr, r1, r2);
}

static WINAPI UINT tt_MsiCreateTransformSummaryInfoW(DWORD hdb, DWORD href, const WCHAR *xform, int err_conds, int val)
{
    ustr x;
    if (!probe_wstr(xform, x) || x.empty()) return ERROR_INVALID_PARAMETER;
    if (restricted_ca_db(hdb) || restricted_ca_db(href)) {
        std::string up = unix_path(x);
        struct stat st;
        if (up.empty() || stat(up.c_str(), &st) != 0) return E_INSTALL_PACKAGE_OPEN_FAILED;
        return ERROR_INVALID_HANDLE;
    }
    return create_transform_suminfo_impl(hdb, href, x, err_conds, val);
}
static WINAPI UINT tt_MsiCreateTransformSummaryInfoA(DWORD hdb, DWORD href, const char *xform, int err_conds, int val)
{
    std::string xa;
    if (!probe_astr(xform, xa)) return ERROR_INVALID_PARAMETER;
    ustr x = ansi_to_u16(xa.c_str());
    return tt_MsiCreateTransformSummaryInfoW(hdb, href, wc(x), err_conds, val);
}

static WINAPI UINT tt_MsiEnableUIPreview(DWORD hdb, DWORD *ph_preview)
{
    DWORD zero = 0;
    if (!ph_preview || !tt_mem_writable(ph_preview, sizeof(DWORD)) ||
        !tt_probe_poke_copy(ph_preview, &zero, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    Ptr<Database> db = get_obj<Database>(hdb, O_DB);
    if (!db || (in_custom_action() && db->pkg_props_cb)) return ERROR_INVALID_HANDLE;
    Ptr<Preview> pv(new (std::nothrow) Preview());
    if (!pv) return 14 /* ERROR_OUTOFMEMORY */;
    pv->db = db;
    DWORD h = handle_new(pv.get());
    if (!tt_probe_poke_copy(ph_preview, &h, sizeof(DWORD))) {
        handle_close(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiPreviewDialogW(DWORD hprev, const WCHAR *dlg)
{
    ustr d;
    if (dlg && !probe_wstr(dlg, d)) return ERROR_INVALID_PARAMETER;
    return preview_dialog_impl(hprev, dlg ? &d : nullptr);
}
static WINAPI UINT tt_MsiPreviewDialogA(DWORD hprev, const char *dlg)
{
    std::string da;
    if (dlg && !probe_astr(dlg, da)) return ERROR_INVALID_PARAMETER;
    ustr d = dlg ? ansi_to_u16(da.c_str()) : ustr();
    return preview_dialog_impl(hprev, dlg ? &d : nullptr);
}
static WINAPI UINT tt_MsiPreviewBillboardW(DWORD hprev, const WCHAR *ctrl, const WCHAR *bb)
{
    if (!get_obj<Preview>(hprev, O_PREVIEW)) return ERROR_INVALID_HANDLE;
    ustr c, b;
    if (!probe_wstr(ctrl, c)) return ERROR_INVALID_PARAMETER;
    if (bb && !probe_wstr(bb, b)) return ERROR_INVALID_PARAMETER;
    return preview_billboard_impl(hprev, c, bb ? &b : nullptr);
}
static WINAPI UINT tt_MsiPreviewBillboardA(DWORD hprev, const char *ctrl, const char *bb)
{
    if (!get_obj<Preview>(hprev, O_PREVIEW)) return ERROR_INVALID_HANDLE;
    std::string ca, ba;
    if (!probe_astr(ctrl, ca)) return ERROR_INVALID_PARAMETER;
    if (bb && !probe_astr(bb, ba)) return ERROR_INVALID_PARAMETER;
    ustr b = bb ? ansi_to_u16(ba.c_str()) : ustr();
    return preview_billboard_impl(hprev, ansi_to_u16(ca.c_str()), bb ? &b : nullptr);
}

static WINAPI UINT tt_MsiBeginTransactionW(const WCHAR *name, DWORD attrs, DWORD *ph_tx, HANDLE *ph_event)
{
    ustr n;
    if (!probe_wstr(name, n)) return ERROR_INVALID_PARAMETER;
    return begin_tx_impl(n, attrs, ph_tx, ph_event);
}
static WINAPI UINT tt_MsiBeginTransactionA(const char *name, DWORD attrs, DWORD *ph_tx, HANDLE *ph_event)
{
    std::string na;
    if (!probe_astr(name, na)) return ERROR_INVALID_PARAMETER;
    return begin_tx_impl(ansi_to_u16(na.c_str()), attrs, ph_tx, ph_event);
}
static WINAPI UINT tt_MsiJoinTransaction(DWORD h_tx, DWORD attrs, HANDLE *ph_event)
{
    HANDLE null_ev = nullptr;
    if ((attrs & ~1u) || !ph_event || !tt_mem_writable(ph_event, sizeof(HANDLE)) ||
        !tt_probe_poke_copy(ph_event, &null_ev, sizeof(HANDLE)))
        return ERROR_INVALID_PARAMETER;
    Ptr<Transaction> tx = get_obj<Transaction>(h_tx, O_TRANSACTION);
    if (!tx) return ERROR_INVALID_HANDLE;

    typedef BOOL (WINAPI *sev_t)(HANDLE);
    typedef HANDLE (WINAPI *cev_t)(void *, BOOL, BOOL, const WCHAR *);
    auto set_ev = api<sev_t>("kernel32", "SetEvent");
    auto create_ev = api<cev_t>("kernel32", "CreateEventW");
    HANDLE nev = nullptr, ndup = nullptr, old_ev = nullptr;
    tt::Ref nev_ref;
    {
        tt::SysvScopedLock l(tx_lock);
        if (!tx->active || active_tx != tx.get()) return E_INVALID_HANDLE_STATE;

        nev = create_ev ? create_ev(nullptr, TRUE, FALSE, nullptr) : nullptr;
        if (!nev) return E_CREATE_FAILED;
        nev_ref = tt::handle(nev, TT_OBJ_EVENT);
        ndup = dup_event_handle(nev);
        if (!ndup) {
            l.unlock();
            if (nev_ref) tt_handle_close_if(nev, nev_ref.get());
            return E_CREATE_FAILED;
        }
        old_ev = tx->owner_event;
        tx->owner_event = ndup;
    }
    if (!tt_probe_poke_copy(ph_event, &nev, sizeof(HANDLE))) {
        bool restored = false;
        bool signal_old = false;
        {
            tt::SysvScopedLock l(tx_lock);
            if (tx->owner_event == ndup) {
                tx->owner_event = old_ev;
                restored = true;
            } else {
                signal_old = (tx->active && active_tx == tx.get());
            }
        }
        if (restored) {
            close_win_handle(ndup);
        } else if (old_ev) {
            if (signal_old && set_ev) set_ev(old_ev);
            close_win_handle(old_ev);
        }
        if (nev_ref) tt_handle_close_if(nev, nev_ref.get());
        return ERROR_INVALID_PARAMETER;
    }
    if (old_ev) {
        if (set_ev) set_ev(old_ev);
        close_win_handle(old_ev);
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEndTransaction(DWORD state)
{
    if (state != 0 /* ROLLBACK */ && state != 1 /* COMMIT */) return ERROR_INVALID_PARAMETER;
    HANDLE ev_to_close = nullptr;
    Transaction *old = nullptr;
    {
        tt::SysvScopedLock l(tx_lock);
        if (!active_tx) return E_INVALID_HANDLE_STATE;
        active_tx->active = false;
        ev_to_close = std::exchange(active_tx->owner_event, nullptr);
        old = std::exchange(active_tx, nullptr);
    }
    close_win_handle(ev_to_close);
    old->release();
    return ERROR_SUCCESS;
}

static WINAPI HRESULT tt_MsiGetFileSignatureInformationW(const WCHAR *path, DWORD flags, const void **pp_cert, BYTE *hash_buf, DWORD *hash_len)
{
    ustr p;
    if (!probe_wstr(path, p)) return (HRESULT)0x80070057u;
    return get_file_sig_info_impl(p, flags, pp_cert, hash_buf, hash_len);
}
static WINAPI HRESULT tt_MsiGetFileSignatureInformationA(const char *path, DWORD flags, const void **pp_cert, BYTE *hash_buf, DWORD *hash_len)
{
    std::string pa;
    if (!probe_astr(path, pa)) return (HRESULT)0x80070057u;
    return get_file_sig_info_impl(ansi_to_u16(pa.c_str()), flags, pp_cert, hash_buf, hash_len);
}

/* ================================================================== Win11 / Server 2025 MSI exports (the rest are with their siblings: msi_product.cpp, msi_package.cpp) */

namespace {
constexpr UINT MSI_ERR_UNKNOWN_PRODUCT = 1605;
constexpr UINT MSI_ERR_UNKNOWN_FEATURE = 1606;
constexpr UINT MSI_ERR_BAD_CONFIG      = 1610;
constexpr UINT MSI_ERR_PATCH_FMT       = 1636;
constexpr int  MSI_INSTALLSTATE_INVALIDARG = -2;
constexpr int  MSI_INSTALLSTATE_UNKNOWN    = -1;

bool msi_decompose_w(const WCHAR *desc, WCHAR prod[39], WCHAR feat[39])
{
    static void *s_fn;
    auto fn = (UINT (WINAPI *)(const WCHAR *, WCHAR *, WCHAR *, WCHAR *, DWORD *))
        tt_cached_builtin(&s_fn, "msi", "MsiDecomposeDescriptorW");
    if (!fn) return false;
    WCHAR comp[39] = {};
    DWORD args_off = 0;
    return fn(desc, prod, feat, comp, &args_off) == ERROR_SUCCESS;
}
} // namespace

static WINAPI UINT tt_MsiConfigureFeatureFromDescriptorW(const WCHAR *desc, int install_state)
{
    ustr d;
    if (!probe_wstr(desc, d) || d.empty()) return ERROR_INVALID_PARAMETER;
    WCHAR prod[39] = {}, feat[39] = {};
    if (!msi_decompose_w((const WCHAR *)d.c_str(), prod, feat)) return ERROR_INVALID_PARAMETER;
    static void *s_fn;
    auto fn = (UINT (WINAPI *)(const WCHAR *, const WCHAR *, int))tt_cached_builtin(&s_fn, "msi", "MsiConfigureFeatureW");
    return fn ? fn(prod, feat, install_state) : MSI_ERR_UNKNOWN_PRODUCT;
}

static WINAPI UINT tt_MsiConfigureFeatureFromDescriptorA(const char *desc, int install_state)
{
    std::string da;
    if (!probe_astr(desc, da) || da.empty()) return ERROR_INVALID_PARAMETER;
    ustr dw = ansi_to_u16(da.c_str());
    return tt_MsiConfigureFeatureFromDescriptorW((const WCHAR *)dw.c_str(), install_state);
}

static WINAPI int tt_MsiQueryFeatureStateFromDescriptorW(const WCHAR *desc)
{
    ustr d;
    if (!probe_wstr(desc, d) || d.empty()) return MSI_INSTALLSTATE_INVALIDARG;
    WCHAR prod[39] = {}, feat[39] = {};
    if (!msi_decompose_w((const WCHAR *)d.c_str(), prod, feat)) return MSI_INSTALLSTATE_INVALIDARG;
    static void *s_fn;
    auto fn = (int (WINAPI *)(const WCHAR *, const WCHAR *))tt_cached_builtin(&s_fn, "msi", "MsiQueryFeatureStateW");
    return fn ? fn(prod, feat) : MSI_INSTALLSTATE_UNKNOWN;
}

static WINAPI int tt_MsiQueryFeatureStateFromDescriptorA(const char *desc)
{
    std::string da;
    if (!probe_astr(desc, da) || da.empty()) return MSI_INSTALLSTATE_INVALIDARG;
    ustr dw = ansi_to_u16(da.c_str());
    return tt_MsiQueryFeatureStateFromDescriptorW((const WCHAR *)dw.c_str());
}

static WINAPI UINT tt_MsiReinstallFeatureFromDescriptorW(const WCHAR *desc, DWORD mode)
{
    ustr d;
    if (!probe_wstr(desc, d) || d.empty()) return ERROR_INVALID_PARAMETER;
    WCHAR prod[39] = {}, feat[39] = {};
    if (!msi_decompose_w((const WCHAR *)d.c_str(), prod, feat)) return ERROR_INVALID_PARAMETER;
    static void *s_fn;
    auto fn = (UINT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD))tt_cached_builtin(&s_fn, "msi", "MsiReinstallFeatureW");
    return fn ? fn(prod, feat, mode) : MSI_ERR_UNKNOWN_PRODUCT;
}

static WINAPI UINT tt_MsiReinstallFeatureFromDescriptorA(const char *desc, DWORD mode)
{
    std::string da;
    if (!probe_astr(desc, da) || da.empty()) return ERROR_INVALID_PARAMETER;
    ustr dw = ansi_to_u16(da.c_str());
    return tt_MsiReinstallFeatureFromDescriptorW((const WCHAR *)dw.c_str(), mode);
}

static WINAPI UINT tt_MsiDeleteUserDataW(const WCHAR *prod_code, const WCHAR *user_sid, DWORD ctx)
{
    (void)user_sid; (void)ctx;
    ustr p;
    if (!probe_wstr(prod_code, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    return MSI_ERR_UNKNOWN_PRODUCT;
}

static WINAPI UINT tt_MsiDeleteUserDataA(const char *prod_code, const char *user_sid, DWORD ctx)
{
    (void)user_sid; (void)ctx;
    std::string p;
    if (!probe_astr(prod_code, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    return MSI_ERR_UNKNOWN_PRODUCT;
}

static UINT check_patch_file_open(const ustr &path)
{
    typedef HANDLE (WINAPI *create_file_w_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    static void *s_cf, *s_ch;
    auto cf = (create_file_w_t)tt_cached_builtin(&s_cf, "kernel32", "CreateFileW");
    auto ch = (close_handle_t)tt_cached_builtin(&s_ch, "kernel32", "CloseHandle");
    if (!cf || !ch) return MSI_ERR_PATCH_FMT;
    DWORD saved_gle = tt_get_last_error();
    HANDLE hf = cf((const WCHAR *)path.c_str(), 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */,
                   nullptr, 3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (!hf || hf == INVALID_HANDLE_VALUE) {
        DWORD err = tt_get_last_error();
        tt_set_last_error(saved_gle);
        return err ? (UINT)err : ERROR_FILE_NOT_FOUND;
    }
    ch(hf);
    tt_set_last_error(saved_gle);
    return ERROR_SUCCESS;
}

static WINAPI UINT tt_MsiExtractPatchXMLDataW(const WCHAR *patch_path, DWORD reserved, WCHAR *xml_buf, DWORD *xml_cch)
{
    if (reserved != 0 || !xml_cch || !tt_mem_writable(xml_cch, sizeof *xml_cch)) return ERROR_INVALID_PARAMETER;
    DWORD cch = 0;
    memcpy(&cch, xml_cch, sizeof cch);
    ustr p;
    if (!probe_wstr(patch_path, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    if (xml_buf && cch) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(xml_buf, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    if (UINT r = check_patch_file_open(p)) return r;
    *xml_cch = 0;
    return MSI_ERR_PATCH_FMT;
}

static WINAPI UINT tt_MsiExtractPatchXMLDataA(const char *patch_path, DWORD reserved, char *xml_buf, DWORD *xml_cch)
{
    if (reserved != 0 || !xml_cch || !tt_mem_writable(xml_cch, sizeof *xml_cch)) return ERROR_INVALID_PARAMETER;
    DWORD cch = 0;
    memcpy(&cch, xml_cch, sizeof cch);
    std::string p;
    if (!probe_astr(patch_path, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    if (xml_buf && cch && !tt_mem_writable(xml_buf, cch)) return ERROR_INVALID_PARAMETER;
    if (UINT r = check_patch_file_open(ansi_to_u16(p.c_str()))) return r;
    *xml_cch = 0;
    return MSI_ERR_PATCH_FMT;
}

static WINAPI UINT tt_MsiGetProductInfoFromScriptW(const WCHAR *script_file, WCHAR *prod_buf, WORD *lang,
                                                    DWORD *ver, WCHAR *name_buf, DWORD *name_cch,
                                                    WCHAR *pkg_buf, DWORD *pkg_cch)
{
    (void)prod_buf; (void)lang; (void)ver; (void)name_buf; (void)name_cch; (void)pkg_buf; (void)pkg_cch;
    ustr sf;
    if (!probe_wstr(script_file, sf) || sf.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_FILE_NOT_FOUND;
}

static WINAPI UINT tt_MsiGetProductInfoFromScriptA(const char *script_file, char *prod_buf, WORD *lang,
                                                    DWORD *ver, char *name_buf, DWORD *name_cch,
                                                    char *pkg_buf, DWORD *pkg_cch)
{
    (void)prod_buf; (void)lang; (void)ver; (void)name_buf; (void)name_cch; (void)pkg_buf; (void)pkg_cch;
    std::string sf;
    if (!probe_astr(script_file, sf) || sf.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_FILE_NOT_FOUND;
}

static WINAPI UINT tt_MsiInvalidateFeatureCache(void) { return ERROR_SUCCESS; }

static WINAPI UINT tt_MsiProcessAdvertiseScriptW(const WCHAR *script_file, const WCHAR *icon_folder,
                                                  HANDLE reg_data, BOOL shortcuts, BOOL remove_items)
{
    (void)icon_folder; (void)reg_data; (void)shortcuts; (void)remove_items;
    ustr sf;
    if (!probe_wstr(script_file, sf) || sf.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_FILE_NOT_FOUND;
}

static WINAPI UINT tt_MsiProcessAdvertiseScriptA(const char *script_file, const char *icon_folder,
                                                  HANDLE reg_data, BOOL shortcuts, BOOL remove_items)
{
    (void)icon_folder; (void)reg_data; (void)shortcuts; (void)remove_items;
    std::string sf;
    if (!probe_astr(script_file, sf) || sf.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_FILE_NOT_FOUND;
}

static ULONG64 g_msi_offline_context = 0;

static WINAPI UINT tt_MsiSetOfflineContextW(ULONG64 flags)
{
    /* Win11 26100: inspects low 32-bit context word (upper 32 bits ignored): 0 -> ERROR_SUCCESS,
     * unknown bits outside low 16 bits -> ERROR_INVALID_PARAMETER (87), non-zero low-word context -> ERROR_FUNCTION_FAILED (1627). */
    DWORD low = (DWORD)flags;
    if (low == 0) {
        __atomic_store_n(&g_msi_offline_context, 0ULL, __ATOMIC_RELEASE);
        return ERROR_SUCCESS;
    }
    if (low & ~0x0000FFFFu) return ERROR_INVALID_PARAMETER;
    return 1627u /* ERROR_FUNCTION_FAILED */;
}

static WINAPI UINT tt_QueryInstanceCount(const WCHAR *prod_code, DWORD *count)
{
    if (!count || !tt_mem_writable(count, sizeof *count)) return ERROR_INVALID_PARAMETER;
    *count = 0;
    ustr p;
    if (!probe_wstr(prod_code, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

TT_EXPORTS("msi", msi_ext,
    TT_X(MsiDatabaseExportW), TT_X(MsiDatabaseExportA),
    TT_X(MsiDatabaseImportW), TT_X(MsiDatabaseImportA),
    TT_X(MsiDatabaseMergeW), TT_X(MsiDatabaseMergeA),
    TT_X(MsiDatabaseGenerateTransformW), TT_X(MsiDatabaseGenerateTransformA),
    TT_X(MsiCreateTransformSummaryInfoW), TT_X(MsiCreateTransformSummaryInfoA),
    TT_X(MsiEnableUIPreview),
    TT_X(MsiPreviewDialogW), TT_X(MsiPreviewDialogA),
    TT_X(MsiPreviewBillboardW), TT_X(MsiPreviewBillboardA),
    TT_X(MsiBeginTransactionW), TT_X(MsiBeginTransactionA),
    TT_X(MsiJoinTransaction), TT_X(MsiEndTransaction),
    TT_X(MsiGetFileSignatureInformationW), TT_X(MsiGetFileSignatureInformationA),
    TT_X(MsiConfigureFeatureFromDescriptorA), TT_X(MsiConfigureFeatureFromDescriptorW),
    TT_X(MsiDeleteUserDataA), TT_X(MsiDeleteUserDataW),
    TT_X(MsiExtractPatchXMLDataA), TT_X(MsiExtractPatchXMLDataW),
    TT_X(MsiGetProductInfoFromScriptA), TT_X(MsiGetProductInfoFromScriptW),
    TT_X(MsiInvalidateFeatureCache),
    TT_X(MsiProcessAdvertiseScriptA), TT_X(MsiProcessAdvertiseScriptW),
    TT_X(MsiQueryFeatureStateFromDescriptorA), TT_X(MsiQueryFeatureStateFromDescriptorW),
    TT_X(MsiReinstallFeatureFromDescriptorA), TT_X(MsiReinstallFeatureFromDescriptorW),
    TT_X(MsiSetOfflineContextW),
    TT_X(QueryInstanceCount))
