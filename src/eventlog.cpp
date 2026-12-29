/*
 * The classic event log (advapi32): RegisterEventSource/ReportEvent write records that OpenEventLog/ReadEventLog,
 * GetNumberOfEventLogRecords, GetOldestEventLogRecord and ClearEventLog see, in every process of the prefix.
 *
 * Each log is a file in Windows' own legacy format (.evt: ELF_LOGFILE_HEADER, EVENTLOGRECORDs, the
 * end-of-file record), $PREFIX/eventlog/<log>.evt. A writer appends under an exclusive flock and writes the
 * header last; readers take a shared one. The log keeps to its MaxSize and Retention (the log's registry key;
 * Windows' defaults 20 MiB, overwrite as needed) by dropping its oldest records; the records never wrap
 * around inside the file (the front is reclaimed instead). Record numbers start at 1 and go on across
 * ClearEventLog, as on Vista and later; ClearEventLog's backup is a .evt of its own. Every record read is
 * checked (lengths at both ends, signature, number, bounds), and a damaged header is never wiped (see
 * LogFile::open). Each handle remembers where its next record is, so reading costs the records read.
 *
 * Which log: Application, System and Security always exist, as do the logs under
 * HKLM\SYSTEM\CurrentControlSet\Services\EventLog. A source is found in the log whose key has a subkey of its
 * name; a log's own name is that log; anything else is the Application log (Windows' rule for unknown
 * sources and for OpenEventLog of a log that does not exist). A handle of either function can report and
 * read; DeregisterEventSource and CloseEventLog close either. Strings are stored in UTF-16; the A functions
 * convert to and from the ANSI code page (ReadEventLogA rebuilds each record with ANSI strings). The
 * service's message files (EventMessageFile) are not read: nothing here formats messages.
 */
#include "titania.h"
#include "util/handle_rights.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/close_error.h"
#include "util/flock_ns.h"
#include "util/host_clock.h"
#include "util/keep_errno.h"
#include "util/reg_internal.h"
#include "util/reg_list.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <pthread.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <string>
#include <vector>

namespace {
#pragma pack(push, 4)
struct ELFHDR { DWORD HeaderSize, Signature, MajorVersion, MinorVersion, StartOffset, EndOffset, CurrentRecordNumber, OldestRecordNumber,
                MaxSize, Flags, Retention, EndHeaderSize; };
struct ELFEOF { DWORD RecordSizeBeginning, One, Two, Three, Four, BeginRecord, EndRecord, CurrentRecordNumber, OldestRecordNumber, RecordSizeEnd; };
struct EVREC { DWORD Length, Reserved, RecordNumber, TimeGenerated, TimeWritten, EventID; WORD EventType, NumStrings, EventCategory, ReservedFlags;
               DWORD ClosingRecordNumber, StringOffset, UserSidLength, UserSidOffset, DataLength, DataOffset; };
#pragma pack(pop)
static_assert(sizeof(ELFHDR) == 48 && sizeof(ELFEOF) == 40 && sizeof(EVREC) == 56, "Windows' layouts");
const DWORD LFLE = 0x654c664c;   /* "LfLe" */
enum { SEQUENTIAL = 1, SEEK = 2, FORWARDS = 4, BACKWARDS = 8 };
enum { ERROR_HANDLE_EOF_ = 38, ERROR_ALREADY_EXISTS_ = 183, ERROR_FILE_EXISTS_ = 80, RPC_S_SERVER_UNAVAILABLE_ = 1722 };

template <class F> F lookup(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
std::u16string lower(std::u16string s) { for (auto &c : s) if (c >= 'A' && c <= 'Z') c = (char16_t)(c + 32); return s; }

/* ------------------------------------------------------------------ which log */
const char16_t *const SVC = u"SYSTEM\\CurrentControlSet\\Services\\EventLog";
HANDLE HKLM_() { return (HANDLE)(intptr_t)(int32_t)0x80000002; }
std::vector<std::u16string> registry_logs()
{
    std::vector<std::u16string> out;
    tt_reg_internal_list_keys(HKLM_(), SVC, 0, out);
    return out;
}
bool log_has_source(const std::u16string &log, const std::u16string &src)
{
    std::u16string path = std::u16string(SVC) + u"\\" + log + u"\\" + src;
    return tt_reg_internal_key_exists(HKLM_(), path.c_str());
}
/* the log a name (a source or a log) writes to and reads from, as its canonical file name */
std::string log_of(const std::u16string &name)
{
    static const char16_t *const builtin[] = { u"Application", u"System", u"Security" };
    std::vector<std::u16string> logs = registry_logs();
    for (const char16_t *b : builtin) { bool seen = false; for (auto &l : logs) seen |= lower(l) == lower(b); if (!seen) logs.push_back(b); }
    for (auto &l : logs) if (lower(l) == lower(name)) { tt::U8 u((const WCHAR *)l.c_str()); return u.c_str(); }
    for (auto &l : logs) if (log_has_source(l, name)) { tt::U8 u((const WCHAR *)l.c_str()); return u.c_str(); }
    if (lower(name) == u"eventlog") return "System";
    return "Application";
}
/* a server name: NULL, empty or this computer are local */
bool local_server(const char16_t *s)
{
    if (!s || !*s) return true;
    while (*s == '\\') s++;
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    WCHAR me[64]; DWORD n = 64;
    auto gcn = lookup<gcn_t>("kernel32", "GetComputerNameW");
    if (!gcn || !gcn(me, &n)) return false;
    return lower(s) == lower(std::u16string((const char16_t *)me, n));
}

/* the log's size limit and what may be overwritten (the log's key: MaxSize, Retention), as Windows reads them:
 * 20 MiB and "overwrite as needed" when unset; the size in 64 KiB steps, at least 64 KiB, at most 1 GiB here
 * (offsets in the file are DWORDs) */
void log_limits(const std::string &log, DWORD *max, DWORD *retention)
{
    *max = 20u << 20; *retention = 0;
    tt::U16 l(log.c_str());
    std::u16string path = std::u16string(SVC) + u"\\" + (const char16_t *)l.c_str();
    DWORD v = 0, n = 4;
    if (!tt_reg_internal_get_value(HKLM_(), path.c_str(), u"MaxSize", 0x10 /* RRF_RT_REG_DWORD */, nullptr, &v, &n) && n == 4) *max = v;
    n = 4;
    if (!tt_reg_internal_get_value(HKLM_(), path.c_str(), u"Retention", 0x10 /* RRF_RT_REG_DWORD */, nullptr, &v, &n) && n == 4) *retention = v;
    *max &= ~0xFFFFu;
    if (*max < 0x10000) *max = 0x10000;
    if (*max > (1u << 30)) *max = 1u << 30;
}

/* ------------------------------------------------------------------ the file */
std::string path_of(const std::string &log)
{
    std::string dir = std::string(tt_prefix) + "/eventlog";
    mkdir(dir.c_str(), 0700);
    std::string f;
    for (char c : log) f += (c == '/' || c == '\\' || c == '.') ? '_' : c;
    return dir + "/" + f + ".evt";
}
bool pread_all(int fd, void *p, size_t n, uint64_t at) { return tt_pread_all(fd, p, n, at); }
bool pwrite_all(int fd, const void *p, size_t n, uint64_t at) { return tt_pwrite_all(fd, p, n, at); }
int ftruncate_eintr(int fd, off_t sz)
{
    int r;
    do { r = ftruncate(fd, sz); } while (r < 0 && errno == EINTR);
    return r;
}
int sync_parent_dir(const std::string &path)
{
    size_t sl = path.rfind('/');
    std::string dir = (sl != std::string::npos) ? (sl ? path.substr(0, sl) : std::string("/")) : std::string(".");
    int dfd;
    do { dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
    if (dfd < 0) return errno;
    int e = tt_fd_sync(dfd, false);
    ::close(dfd);
    return (e && e != EROFS) ? e : 0;
}
ELFEOF eof_of(const ELFHDR &h) { return { 40, 0x11111111, 0x22222222, 0x33333333, 0x44444444, h.StartOffset, h.EndOffset, h.CurrentRecordNumber, h.OldestRecordNumber, 40 }; }
const DWORD MAX_RECORD = 0x40000;   /* one record at most (the strings' 31,839-character limit allows ~64 KiB each) */
enum { ERROR_EVENTLOG_FILE_CORRUPT_ = 1500, ERROR_LOG_FILE_FULL_ = 1502 };
/* the header as one the file can hold: its fields agree with each other and the file's size */
bool header_ok(const ELFHDR &h, uint64_t size)
{
    return h.HeaderSize == 48 && h.Signature == LFLE && h.EndHeaderSize == 48 && h.StartOffset >= 48 && h.StartOffset <= h.EndOffset &&
           (uint64_t)h.EndOffset + sizeof(ELFEOF) <= size && h.OldestRecordNumber <= h.CurrentRecordNumber && h.OldestRecordNumber >= 1;
}
std::vector<uint8_t> build(bool ansi, const EVREC &base, const char16_t *source, const char16_t *computer, const uint8_t *sid, DWORD sidlen,
                           const std::vector<std::u16string> &strs, const uint8_t *data, DWORD dlen);
/* the log's file, opened and locked (shared or exclusive), its header read. An empty file gets a new header. A
 * header that is not right is never wiped: readers fail (ERROR_EVENTLOG_FILE_CORRUPT), a writer puts the file
 * aside as <log>.evt.corrupt (for whoever wants to look at it) and starts a new log. */
struct LogFile {
    int fd = -1; bool locked = false; ELFHDR h = {}; DWORD err = 0;
    std::string log;
    /* (under LOCK_EX) the file as <log>.evt.corrupt; rename moves a symlink itself */
    bool set_aside()
    {
        std::string path = path_of(log);
        TT_TRACE("event log %s: the file is damaged; kept as %s.corrupt, a new log starts\n", log.c_str(), path.c_str());
        bool ok = !rename(path.c_str(), (path + ".corrupt").c_str());
        if (ok) (void)sync_parent_dir(path);
        close();
        return ok;
    }
    bool open_backup(const std::string &path)
    {
        do { fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
        if (fd < 0) { err = (errno == ENOENT || errno == ENOTDIR) ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED; return false; }
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)(1u << 30)) {
            close();
            err = ERROR_ACCESS_DENIED;
            return false;
        }
        if (tt_flock_lock_ns_for(fd, LOCK_SH, 1000) != 0) { close(); err = ERROR_ACCESS_DENIED; return false; }
        locked = true;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)(1u << 30) ||
            st.st_size < (off_t)(sizeof(ELFHDR) + sizeof(ELFEOF)) ||
            !pread_all(fd, &h, sizeof h, 0) || !header_ok(h, (uint64_t)st.st_size)) {
            close();
            err = ERROR_EVENTLOG_FILE_CORRUPT_;
            return false;
        }
        return true;
    }
    bool open(const std::string &name, bool exclusive, bool writer)
    {
        log = name;
        std::string path = path_of(log);
        for (int tries = 0; tries < 8; tries++) {
            if (!exclusive && !writer) {
                /* Read-only fast path: O_RDONLY + LOCK_SH allows concurrent readers without serializing on LOCK_EX. */
                do { fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
                if (fd >= 0) {
                    struct stat st, ps;
                    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)(1u << 30)) { close(); err = ERROR_ACCESS_DENIED; return false; }
                    if (tt_flock_lock_ns_for(fd, LOCK_SH, 1000) != 0) { close(); err = ERROR_ACCESS_DENIED; return false; }
                    locked = true;
                    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)(1u << 30) ||
                        lstat(path.c_str(), &ps) || st.st_ino != ps.st_ino) { close(); continue; }
                    if (st.st_size > 0) {
                        if (!pread_all(fd, &h, sizeof h, 0) || !header_ok(h, (uint64_t)st.st_size)) { close(); err = ERROR_EVENTLOG_FILE_CORRUPT_; return false; }
                        return true;
                    }
                    close();   /* empty file: fall through to initialize header once under LOCK_EX */
                } else if (errno != ENOENT) {
                    err = ERROR_ACCESS_DENIED;
                    return false;
                }
            }
            do { fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW, 0600); } while (fd < 0 && errno == EINTR);
            if (fd < 0) { err = ERROR_ACCESS_DENIED; return false; }
            struct stat st, ps;
            if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)(1u << 30)) { close(); err = ERROR_ACCESS_DENIED; return false; }
            if (tt_flock_lock_ns_for(fd, LOCK_EX, 1000) != 0) { close(); err = ERROR_ACCESS_DENIED; return false; }
            locked = true;
            if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)(1u << 30) ||
                lstat(path.c_str(), &ps) || st.st_ino != ps.st_ino) { close(); continue; }   /* put aside meanwhile: the new one */
            if (st.st_size == 0) {
                ELFHDR init_h = { 48, LFLE, 1, 1, 48, 48, 1, 1, 0, 0, 0, 48 };   /* new: the first record will be number 1 */
                ELFEOF e = eof_of(init_h);
                if (!pwrite_all(fd, &e, sizeof e, 48) || tt_fd_sync(fd, true) != 0 ||
                    !pwrite_all(fd, &init_h, sizeof init_h, 0) || tt_fd_sync(fd, false) != 0 ||
                    tt_fd_close_error(fd) != 0 || sync_parent_dir(path) != 0) {
                    (void)ftruncate_eintr(fd, 0);
                    close();
                    err = ERROR_ACCESS_DENIED;
                    return false;
                }
                h = init_h;
                if (log == "System" || log == "Application") {
                    /* Seed initial Windows startup records (System: incl. EVENT_EventlogStarted 0x80001775; Application: 1 startup record). */
                    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
                    WCHAR comp[64] = { 0 }; DWORD cn = 64;
                    if (auto gcn = lookup<gcn_t>("kernel32", "GetComputerNameW")) gcn(comp, &cn);
                    uint8_t zeros[24] = {};
                    std::vector<std::u16string> empty_strs;
                    DWORD now = (DWORD)(uint64_t)tt_host_clock(CLOCK_REALTIME).sec;
                    int nseed = (log == "System") ? 10 : 1;
                    for (int k = 0; k < nseed; k++) {
                        EVREC r = {};
                        r.TimeGenerated = r.TimeWritten = now;
                        r.EventID = (log == "System")
                            ? (k == 0 ? 0x80001775u /* EVENT_EventlogStarted */ : (0x40001776u + (DWORD)k))
                            : 0x40000001u;
                        r.EventType = 4 /* EVENTLOG_INFORMATION_TYPE */;
                        std::vector<uint8_t> rec = build(false, r, u"EventLog", (const char16_t *)comp, nullptr, 0, empty_strs, zeros, sizeof zeros);
                        append(rec, 20u << 20, 0);
                    }
                }
            } else if (!pread_all(fd, &h, sizeof h, 0) || !header_ok(h, (uint64_t)st.st_size)) {
                if (!writer) { close(); err = ERROR_EVENTLOG_FILE_CORRUPT_; return false; }
                if (!set_aside()) { err = ERROR_EVENTLOG_FILE_CORRUPT_; return false; }
                continue;
            }
            if (!exclusive) {
                /* downgraded once the header is known to be there. That is not atomic: a writer may have
                 * appended, cleared or put the file aside meanwhile, so the header is read again */
                if (tt_flock_lock_ns_for(fd, LOCK_SH, 1000) != 0) { close(); err = ERROR_ACCESS_DENIED; return false; }
                tt_nosuspend_leave();
                if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)(1u << 30) ||
                    lstat(path.c_str(), &ps) || st.st_ino != ps.st_ino) { close(); continue; }
                if (!pread_all(fd, &h, sizeof h, 0) || !header_ok(h, (uint64_t)st.st_size)) { close(); err = ERROR_EVENTLOG_FILE_CORRUPT_; return false; }
            }
            return true;
        }
        err = ERROR_ACCESS_DENIED;
        return false;
    }
    int close()
    {
        int e = 0;
        if (fd >= 0) {
            int r;
            if (locked) { locked = false; r = tt_flock_close_ns(fd); }
            else r = ::close(fd);
            if (r != 0 && errno != EINTR) e = errno;
            fd = -1;
        }
        return e;
    }
    ~LogFile() { close(); }
    /* the head of the record at off, if it is record num and lies inside the log */
    bool head_at(DWORD off, DWORD num, DWORD *len)
    {
        DWORD v[3];
        if (off < h.StartOffset || off >= h.EndOffset || h.EndOffset - off < sizeof(EVREC) + 4 || !pread_all(fd, v, sizeof v, off)) return false;
        if (v[0] < sizeof(EVREC) + 4 || v[0] % 4 || v[0] > MAX_RECORD || v[0] > h.EndOffset - off || v[1] != LFLE || v[2] != num) return false;
        *len = v[0];
        return true;
    }
    /* the whole record at off (record num): its closing length must match too */
    bool record_at(DWORD off, DWORD num, std::vector<uint8_t> *out)
    {
        DWORD len;
        if (!head_at(off, num, &len)) return false;
        out->resize(len);
        if (!pread_all(fd, out->data(), len, off)) return false;
        DWORD tail; memcpy(&tail, out->data() + len - 4, 4);
        return tail == len;
    }
    /* the offset of record num, walking from a known record (from, at) or from the oldest; false: damaged */
    bool locate(DWORD num, DWORD from, DWORD at, DWORD *off)
    {
        DWORD len;
        if (!(from >= h.OldestRecordNumber && from < h.CurrentRecordNumber && head_at(at, from, &len))) { from = h.OldestRecordNumber; at = h.StartOffset; }
        while (from < num) { if (!head_at(at, from, &len)) return false; at += len; from++; }
        while (from > num) {   /* back: the closing length of the record before */
            DWORD tail;
            if (at < h.StartOffset + sizeof(EVREC) + 4 || !pread_all(fd, &tail, 4, at - 4) || tail > at - h.StartOffset) return false;
            at -= tail; from--;
            if (!head_at(at, from, &len) || len != tail) return false;
        }
        *off = at;
        return true;
    }
    /* Crash-safe atomic replacement (CRS-1): stage compacted/cleared log into an O_EXCL|O_NOFOLLOW temp,
     * sync data + verify close, take LOCK_EX on the new inode before rename, sync parent dir, then swap fd. */
    bool replace_atomic(const ELFHDR &n, DWORD old_start, DWORD live, const std::vector<uint8_t> *rec)
    {
        std::string path = path_of(log);
        static uint32_t tmp_seq = 0;
        std::string tmp;
        int tfd = -1;
        for (int tries = 0; tries < 16; tries++) {
            char sfx[48];
            snprintf(sfx, sizeof sfx, ".tmp.%u.%llu.%u", (unsigned)getpid(),
                     (unsigned long long)tt_monotonic_100ns(),
                     (unsigned)__atomic_add_fetch(&tmp_seq, 1u, __ATOMIC_RELAXED));
            tmp = path + sfx;
            do { tfd = ::open(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); } while (tfd < 0 && errno == EINTR);
            if (tfd >= 0) break;
            if (errno != EEXIST) return false;
        }
        if (tfd < 0) return false;
        ELFEOF e = eof_of(n);
        bool ok = pwrite_all(tfd, &n, sizeof n, 0);
        if (ok && live) {
            uint8_t sbuf[4096];
            size_t cap = live > sizeof sbuf ? std::min<size_t>(live, 262144u) : sizeof sbuf;
            std::unique_ptr<uint8_t[]> hbuf(live > sizeof sbuf ? new (std::nothrow) uint8_t[cap] : nullptr);
            uint8_t *buf = hbuf ? hbuf.get() : sbuf;
            size_t bufsz = hbuf ? cap : sizeof sbuf;
            for (DWORD d = 0; ok && d < live;) {
                DWORD k = (live - d < bufsz) ? (live - d) : (DWORD)bufsz;
                ok = pread_all(fd, buf, k, old_start + d) && pwrite_all(tfd, buf, k, 48 + d);
                d += k;
            }
        }
        if (ok && rec && !rec->empty())
            ok = pwrite_all(tfd, rec->data(), rec->size(), 48 + live);
        if (ok)
            ok = pwrite_all(tfd, &e, sizeof e, n.EndOffset) &&
                 tt_fd_sync(tfd, false) == 0 &&
                 tt_fd_close_error(tfd) == 0;
        if (!ok) {
            ::close(tfd);
            unlink(tmp.c_str());
            return false;
        }
        if (tt_flock_lock_ns(tfd, LOCK_EX | LOCK_NB) != 0) {
            ::close(tfd);
            unlink(tmp.c_str());
            return false;
        }
        if (rename(tmp.c_str(), path.c_str()) != 0) {
            tt_flock_close_ns(tfd);
            unlink(tmp.c_str());
            return false;
        }
        int dsync = sync_parent_dir(path);
        int old_fd = fd;
        fd = tfd;
        if (old_fd >= 0) {
            if (locked) tt_flock_close_ns(old_fd);
            else ::close(old_fd);
        }
        locked = true;
        h = n;
        return dsync == 0;
    }
    /* a record at the end. A log at its size limit loses its oldest records, as far as its retention allows
     * (0 overwrite as needed, 0xFFFFFFFF never, else only records older than that many seconds); front reclaim
     * stages via atomic temp+sync+rename, and normal appends sync record+EOF before updating the header (CRS-1). */
    DWORD append(std::vector<uint8_t> &rec, DWORD max, DWORD retention)
    {
        ELFHDR n = h;
        DWORD len0, tail0;   /* the oldest record, both its lengths */
        if (n.OldestRecordNumber != n.CurrentRecordNumber &&
            (!head_at(n.StartOffset, n.OldestRecordNumber, &len0) || !pread_all(fd, &tail0, 4, n.StartOffset + len0 - 4) || tail0 != len0))
            return ERROR_EVENTLOG_FILE_CORRUPT_;
        DWORD need = (DWORD)rec.size();
        if ((uint64_t)need + sizeof(ELFHDR) + sizeof(ELFEOF) > max) return ERROR_LOG_FILE_FULL_;
        uint32_t now = (uint32_t)(uint64_t)tt_host_clock(CLOCK_REALTIME).sec;
        while ((uint64_t)(n.EndOffset - n.StartOffset) + need + sizeof(ELFHDR) + sizeof(ELFEOF) > max) {
            std::vector<uint8_t> old;
            if (n.OldestRecordNumber == n.CurrentRecordNumber) break;
            if (!record_at(n.StartOffset, n.OldestRecordNumber, &old)) return ERROR_EVENTLOG_FILE_CORRUPT_;
            EVREC r; memcpy(&r, old.data(), sizeof r);
            if (retention == 0xFFFFFFFF || (retention && now - r.TimeWritten < retention)) return ERROR_LOG_FILE_FULL_;
            n.StartOffset += (DWORD)old.size(); n.OldestRecordNumber++;
        }
        bool reclaim = n.StartOffset > 48 && (n.StartOffset - 48 > max / 4 || n.StartOffset == n.EndOffset);
        EVREC r; memcpy(&r, rec.data(), sizeof r);
        r.RecordNumber = n.CurrentRecordNumber;
        memcpy(rec.data(), &r, sizeof r);
        n.CurrentRecordNumber++;
        n.MaxSize = max; n.Retention = retention;
        if (reclaim) {
            DWORD old_start = n.StartOffset;
            DWORD live = n.EndOffset - n.StartOffset;
            n.StartOffset = 48;
            n.EndOffset = 48 + live + need;
            return replace_atomic(n, old_start, live, &rec) ? 0 : ERROR_LOG_FILE_FULL_;
        }
        DWORD at = n.EndOffset;
        n.EndOffset += need;
        ELFEOF e = eof_of(n);
        if (!pwrite_all(fd, rec.data(), rec.size(), at) ||
            !pwrite_all(fd, &e, sizeof e, n.EndOffset) ||
            tt_fd_sync(fd, true) != 0) {
            ELFEOF old_eof = eof_of(h);
            (void)pwrite_all(fd, &old_eof, sizeof old_eof, h.EndOffset);
            (void)ftruncate_eintr(fd, (off_t)h.EndOffset + (off_t)sizeof(ELFEOF));
            (void)tt_fd_sync(fd, false);
            return ERROR_LOG_FILE_FULL_;
        }
        if (!pwrite_all(fd, &n, sizeof n, 0) ||
            ftruncate_eintr(fd, (off_t)n.EndOffset + (off_t)sizeof(ELFEOF)) != 0 ||
            tt_fd_sync(fd, false) != 0 ||
            tt_fd_close_error(fd) != 0)
            return ERROR_LOG_FILE_FULL_;
        h = n;
        return 0;
    }
};

/* ------------------------------------------------------------------ records */
void put(std::vector<uint8_t> &v, const void *p, size_t n) { v.insert(v.end(), (const uint8_t *)p, (const uint8_t *)p + n); }
void put_str16(std::vector<uint8_t> &v, const char16_t *s) { put(v, s, (std::char_traits<char16_t>::length(s) + 1) * 2); }
void put_stra(std::vector<uint8_t> &v, const char16_t *s) { tt::A8 a((const WCHAR *)s); const char *c = a.c_str() ? a.c_str() : ""; put(v, c, strlen(c) + 1); }
void align4(std::vector<uint8_t> &v) { while (v.size() % 4) v.push_back(0); }
/* one record: the fixed part, the source and computer names, the SID, the strings, the data, the closing length */
std::vector<uint8_t> build(bool ansi, const EVREC &base, const char16_t *source, const char16_t *computer, const uint8_t *sid, DWORD sidlen,
                           const std::vector<std::u16string> &strs, const uint8_t *data, DWORD dlen)
{
    std::vector<uint8_t> v(sizeof(EVREC));
    EVREC r = base;
    if (ansi) { put_stra(v, source); put_stra(v, computer); } else { put_str16(v, source); put_str16(v, computer); }
    while (v.size() % 8) v.push_back(0);
    r.UserSidLength = sidlen; r.UserSidOffset = (DWORD)v.size();
    if (sidlen) put(v, sid, sidlen);
    r.StringOffset = (DWORD)v.size(); r.NumStrings = (WORD)strs.size();
    for (auto &s : strs) if (ansi) put_stra(v, s.c_str()); else put_str16(v, s.c_str());
    r.DataLength = dlen; r.DataOffset = (DWORD)v.size();
    if (dlen) put(v, data, dlen);
    align4(v);
    v.resize(v.size() + 4);
    r.Length = (DWORD)v.size(); r.Reserved = LFLE;
    memcpy(v.data(), &r, sizeof r);
    memcpy(v.data() + v.size() - 4, &r.Length, 4);
    return v;
}
/* a part [off, off + len) inside n bytes, written so no sum can wrap (32-bit size_t included) */
bool inside(size_t n, DWORD off, DWORD len) { return off <= n && len <= n - off; }
/* a stored (UTF-16) record taken apart again: false when it is malformed */
bool parse(const std::vector<uint8_t> &v, EVREC *r, std::u16string *src, std::u16string *comp, std::vector<std::u16string> *strs)
{
    if (v.size() < sizeof(EVREC) + 4) return false;
    memcpy(r, v.data(), sizeof *r);
    size_t end = v.size() - 4;   /* (the closing length is no part's) */
    auto str_at = [&](size_t at, std::u16string *out) -> size_t {
        out->clear();
        while (at + 2 <= end) { char16_t c; memcpy(&c, &v[at], 2); at += 2; if (!c) return at; *out += c; }
        return 0;
    };
    size_t at = str_at(sizeof(EVREC), src);
    if (!at || !(at = str_at(at, comp))) return false;
    if (r->StringOffset < sizeof(EVREC) || !inside(end, r->StringOffset, 0) || (r->UserSidLength && !inside(end, r->UserSidOffset, r->UserSidLength)) ||
        !inside(end, r->DataOffset, r->DataLength))
        return false;
    at = r->StringOffset;
    for (WORD i = 0; i < r->NumStrings; i++) { std::u16string s; if (!(at = str_at(at, &s))) return false; strs->push_back(s); }
    return true;
}
bool to_ansi(const std::vector<uint8_t> &v, std::vector<uint8_t> *out)
{
    EVREC r; std::u16string src, comp; std::vector<std::u16string> strs;
    if (!parse(v, &r, &src, &comp, &strs)) return false;
    *out = build(true, r, src.c_str(), comp.c_str(), r.UserSidLength ? v.data() + r.UserSidOffset : nullptr, r.UserSidLength, strs,
                 r.DataLength ? v.data() + r.DataOffset : nullptr, r.DataLength);
    return true;
}

/* ------------------------------------------------------------------ handles */
/* a handle: its log, its source name, its read position (the next record and where it was: checked before use,
 * so a log that changed underneath is walked again instead of trusted) and its limits */
struct EvHandle {
    std::string log; std::u16string source; DWORD max = 0, retention = 0;
    bool is_backup = false; std::string backup_path;
    int refs = 1;                                  /* the handle list's, and each call's (under lock) */
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; /* the read position */
    bool started = false, last_fwd = true; DWORD next = 0, next_off = 0;
    tt_object *notify_evt = nullptr;               /* guarded by lock */
    ~EvHandle() { if (notify_evt) tt_object_release(notify_evt); pthread_mutex_destroy(&m); }
};
bool open_handle_log(const EvHandle *e, LogFile &f, bool exclusive, bool writer)
{
    if (e->is_backup) {
        if (exclusive || writer) { f.err = ERROR_ACCESS_DENIED; return false; }
        return f.open_backup(e->backup_path);
    }
    return f.open(e->log, exclusive, writer);
}
std::vector<EvHandle *> handles;
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* the handle list; the files' own flock orders processes */
/* a handle in use: a CloseEventLog meanwhile cannot free it */
struct Use {
    EvHandle *e = nullptr;
    explicit Use(HANDLE h) { tt::ScopedLock l(lock); for (EvHandle *x : handles) if (x == (EvHandle *)h) { e = x; e->refs++; break; } }
    ~Use() { if (!e) return; bool last; { tt::ScopedLock l(lock); last = !--e->refs; } if (last) delete e; }
    Use(const Use &) = delete;
};
HANDLE open_handle(const char16_t *server, const char16_t *name)
{
    tt::KeepErrno keep_errno;
    size_t nlen = 0;
    if (!name || !tt_safe_cwcsnlen((const WCHAR *)name, 1u << 20, &nlen) || nlen == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    std::u16string name_snap;
    if (!tt::try_str_reset_resize(name_snap, nlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!tt_peek_copy(&name_snap[0], name, nlen * sizeof(char16_t))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (server) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)server, 260, &slen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
        char16_t sbuf[261] = {};
        if (slen && !tt_peek_copy(sbuf, server, slen * sizeof(char16_t))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
        sbuf[slen] = 0;
        if (!local_server(sbuf)) { tt_set_last_error(RPC_S_SERVER_UNAVAILABLE_); return NULL; }
    }
    EvHandle *e = new (std::nothrow) EvHandle();
    if (!e) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    e->source = std::move(name_snap);
    e->log = log_of(e->source);
    log_limits(e->log, &e->max, &e->retention);
    int fd;
    do { fd = ::open(path_of(e->log).c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW, 0600); } while (fd < 0 && errno == EINTR);   /* (the store must be writable) */
    if (fd < 0) { delete e; tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { ::close(fd); delete e; tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
    ::close(fd);
    /* Mirror a backing .evtx file in C:\Windows\System32\winevt\Logs\<log>.evtx (Windows creates it on log open) */
    {
        std::string safe;
        for (char c : e->log) safe += (c == '/' || c == '\\' || c == '.') ? '_' : c;
        if (!safe.empty()) {
            char *wdir = tt_win_to_unix("C:\\Windows\\System32\\winevt");
            if (wdir) { mkdir(wdir, 0755); free(wdir); }
            char *ldir = tt_win_to_unix("C:\\Windows\\System32\\winevt\\Logs");
            if (ldir) {
                mkdir(ldir, 0755);
                int efd;
                do { efd = ::open((std::string(ldir) + "/" + safe + ".evtx").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW, 0644); } while (efd < 0 && errno == EINTR);
                if (efd >= 0) ::close(efd);
                free(ldir);
            }
        }
    }
    bool added = false;
    {
        tt::ScopedLock l(lock);
        if (tt::try_vec_grow(handles, handles.size() + 1)) {
            handles.push_back(e);
            added = true;
        }
    }
    if (!added) { delete e; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return (HANDLE)e;
}
BOOL close_handle(HANDLE h)
{
    EvHandle *gone = nullptr;
    bool found = false;
    {
        tt::ScopedLock l(lock);
        for (size_t i = 0; i < handles.size(); i++)
            if (handles[i] == (EvHandle *)h) { EvHandle *e = handles[i]; handles.erase(handles.begin() + (long)i); found = true; if (!--e->refs) gone = e; break; }
    }
    if (!found) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    delete gone;   /* (a call still using it frees it when it ends) */
    return TRUE;
}
BOOL report(HANDLE h, WORD type, WORD cat, DWORD id, const void *sid, const std::vector<std::u16string> &strs, DWORD dlen, const void *data)
{
    tt::KeepErrno keep_errno;
    Use u(h);
    EvHandle *e = u.e;
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD sidlen = 0;
    uint8_t sid_snap[8 + 4 * 15] = {};
    if (sid) {
        if (!tt_peek_copy(sid_snap, sid, 8u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (sid_snap[0] != 1 || sid_snap[1] > 15) { tt_set_last_error(1337 /* ERROR_INVALID_SID */); return FALSE; }
        sidlen = 8 + 4u * sid_snap[1];
        if (sidlen > 8u && !tt_peek_copy(sid_snap + 8, (const uint8_t *)sid + 8, sidlen - 8u)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (dlen > 0 && !data) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Windows' limits: 31,839 characters a string; here also a record of at most 256 KiB (a bigger one could
     * not be read back): a lower bound first (nothing huge is built), the record's real size below */
    uint64_t total = sizeof(EVREC) + sidlen + (uint64_t)dlen + (e->source.size() + 1) * 2;
    for (auto &s : strs) { if (s.size() > 31839) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } total += (s.size() + 1) * 2; }
    if (dlen > MAX_RECORD || total > MAX_RECORD) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::TryBuf data_snap;
    if (dlen > 0) {
        if (!data_snap.resize(dlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(data_snap.data(), data, dlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    switch (type) {   /* any other type is recorded as EVENTLOG_SUCCESS (Vista and later) */
    case 0: case 1: case 2: case 4: case 8: case 0x10: break;
    default: type = 0;
    }
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    WCHAR comp[64] = { 0 }; DWORD cn = 64;
    if (auto gcn = lookup<gcn_t>("kernel32", "GetComputerNameW")) gcn(comp, &cn);
    EVREC r = {};
    r.TimeGenerated = r.TimeWritten = (DWORD)(uint64_t)tt_host_clock(CLOCK_REALTIME).sec;
    r.EventID = id; r.EventType = type; r.EventCategory = cat;
    std::vector<uint8_t> rec = build(false, r, e->source.c_str(), (const char16_t *)comp, sidlen ? sid_snap : nullptr, sidlen, strs, dlen ? data_snap.bytes() : nullptr, dlen);
    if (rec.size() > MAX_RECORD) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (e->is_backup) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    LogFile f;
    if (!f.open(e->log, true, true)) { tt_set_last_error(f.err); return FALSE; }
    DWORD err = f.append(rec, e->max, e->retention);
    if (err == ERROR_EVENTLOG_FILE_CORRUPT_) {   /* (its oldest record is bad: put aside, a new log) */
        if (f.set_aside() && f.open(e->log, true, true)) err = f.append(rec, e->max, e->retention);
        else err = f.err ? f.err : (DWORD)ERROR_EVENTLOG_FILE_CORRUPT_;
    }
    if (!err && f.close() != 0) err = ERROR_LOG_FILE_FULL_;
    if (err) { tt_set_last_error(err); return FALSE; }
    std::vector<tt_object *> to_signal;
    {
        tt::ScopedLock l(lock);
        for (EvHandle *x : handles) {
            if (!x->is_backup && x->log == e->log && x->notify_evt) {
                if (!tt::try_vec_grow(to_signal, to_signal.size() + 1)) break;
                __atomic_add_fetch(&x->notify_evt->refs, 1, __ATOMIC_ACQ_REL);
                to_signal.push_back(x->notify_evt);
            }
        }
    }
    for (tt_object *ev : to_signal) {
        tt_event_set(ev);
        tt_object_release(ev);
    }
    if (tt_debug) { tt::U8 s((const WCHAR *)e->source.c_str()); tt_log("event log %s: %s, type %u, id %#x, %u strings\n", e->log.c_str(), s.c_str(), type, id, (unsigned)strs.size()); }
    return TRUE;
}
/* ReadEventLog: as many whole records as fit, from the handle's position (sequential) or a record number (seek);
 * only the records read are read from the file */
BOOL read_log(HANDLE h, DWORD flags, DWORD offset, void *buf, DWORD size, DWORD *read, DWORD *needed, bool ansi)
{
    tt::KeepErrno keep_errno;
    /* Win11 26100 checks the handle first, then the flags and pointers (Wine's tests expect XP's reverse order) */
    Use u(h);
    EvHandle *e = u.e;
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    bool seq = flags & SEQUENTIAL, seek = flags & SEEK, fwd = flags & FORWARDS, back = flags & BACKWARDS;
    if (seq == seek || fwd == back || (flags & ~15u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || !read || !needed) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(read, sizeof(*read)) || !tt_mem_writable(needed, sizeof(*needed)) ||
        (size && !tt_mem_writable(buf, std::min<size_t>(size, 64u << 20)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> local_buf;
    DWORD err = 0, out_needed = 0, new_next = 0, new_next_off = 0;
    bool update_cursor = false;
    {
        tt::ScopedLock pl(e->m);
        LogFile f;
        if (!open_handle_log(e, f, false, false)) { tt_set_last_error(f.err); return FALSE; }
        DWORD oldest = f.h.OldestRecordNumber, end = f.h.CurrentRecordNumber;   /* records [oldest, end) */
        DWORD at;
        if (seek) {
            if (offset < oldest || offset >= end) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            at = offset;
        } else {
            if (!e->started) {
                at = fwd ? oldest : (end > oldest ? end - 1 : 0);
            } else if (fwd == e->last_fwd) {
                at = e->next;
            } else {
                at = fwd ? (e->next + 1) : (e->next > 0 ? e->next - 1 : 0);
            }
            if (at < oldest && fwd) at = oldest;   /* the oldest went (cleared, overwritten) */
        }
        if (at < oldest || at >= end) { tt_set_last_error(ERROR_HANDLE_EOF_); return FALSE; }
        DWORD off;
        if (!f.locate(at, e->started ? e->next : 0, e->next_off, &off)) { tt_set_last_error(ERROR_EVENTLOG_FILE_CORRUPT_); return FALSE; }
        DWORD done = 0, r = at;
        std::vector<uint8_t> v, a;
        for (;;) {
            if (!f.record_at(off, r, &v)) { if (done) break; err = ERROR_EVENTLOG_FILE_CORRUPT_; break; }
            if (ansi && !to_ansi(v, &a)) { if (done) break; err = ERROR_EVENTLOG_FILE_CORRUPT_; break; }
            const std::vector<uint8_t> &out = ansi ? a : v;
            if (out.size() > size - done) {
                if (!done) {
                    out_needed = (DWORD)out.size();
                    err = ERROR_INSUFFICIENT_BUFFER;
                    new_next = r; new_next_off = off; update_cursor = true;
                }
                break;
            }
            if (!tt::try_vec_grow(local_buf, local_buf.size() + out.size())) {
                err = ERROR_NOT_ENOUGH_MEMORY;
                break;
            }
            local_buf.insert(local_buf.end(), out.begin(), out.end());
            done += (DWORD)out.size();
            if (fwd) { off += (DWORD)v.size(); if (++r >= end) break; }
            else { if (r-- == oldest) break; DWORD tail; if (!pread_all(f.fd, &tail, 4, off - 4) || tail > off - f.h.StartOffset) break; off -= tail; }
        }
        if (!err) { new_next = r; new_next_off = off; update_cursor = true; }
    }
    if (err == ERROR_INSUFFICIENT_BUFFER) {
        DWORD z = 0;
        if (!tt_mem_writable(read, sizeof *read) || !tt_mem_writable(needed, sizeof *needed) ||
            !tt_poke_copy(read, &z, sizeof z) || !tt_poke_copy(needed, &out_needed, sizeof out_needed)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (update_cursor) {
            tt::ScopedLock pl(e->m);
            e->started = true; e->last_fwd = fwd; e->next = new_next; e->next_off = new_next_off;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (err) { tt_set_last_error(err); return FALSE; }
    DWORD got = (DWORD)local_buf.size(), z = 0;
    if (!tt_mem_writable(read, sizeof *read) || !tt_mem_writable(needed, sizeof *needed) ||
        (!local_buf.empty() && !tt_mem_writable(buf, local_buf.size())) ||
        (!local_buf.empty() && !tt_poke_copy(buf, local_buf.data(), local_buf.size())) ||
        !tt_poke_copy(read, &got, sizeof got) || !tt_poke_copy(needed, &z, sizeof z)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (update_cursor) {
        tt::ScopedLock pl(e->m);
        e->started = true; e->last_fwd = fwd; e->next = new_next; e->next_off = new_next_off;
    }
    return TRUE;
}
}

static HANDLE open_handle_a(const char *server, const char *name)
{
    size_t nlen = 0;
    if (!name || !tt_safe_cstrnlen(name, 1u << 20, &nlen) || nlen == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    std::string nsnap;
    if (!tt::try_str_reset_resize(nsnap, nlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!tt_peek_copy(&nsnap[0], name, nlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    char sbuf[261] = {};
    if (server) {
        size_t slen = 0;
        if (!tt_safe_cstrnlen(server, 260, &slen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
        if (slen && !tt_peek_copy(sbuf, server, slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        sbuf[slen] = 0;
    }
    tt::A16 s(server ? sbuf : nullptr), n(nsnap.c_str());
    return open_handle(server ? (const char16_t *)s.c_str() : nullptr, (const char16_t *)n.c_str());
}
static WINAPI HANDLE tt_RegisterEventSourceW(const WCHAR *server, const WCHAR *source) { return open_handle((const char16_t *)server, (const char16_t *)source); }
static WINAPI HANDLE tt_RegisterEventSourceA(const char *server, const char *source) { return open_handle_a(server, source); }
static WINAPI HANDLE tt_OpenEventLogW(const WCHAR *server, const WCHAR *log) { return open_handle((const char16_t *)server, (const char16_t *)log); }
static WINAPI HANDLE tt_OpenEventLogA(const char *server, const char *log) { return open_handle_a(server, log); }
static WINAPI BOOL tt_DeregisterEventSource(HANDLE h) { return close_handle(h); }
static WINAPI BOOL tt_CloseEventLog(HANDLE h) { return close_handle(h); }
static WINAPI BOOL tt_ReportEventW(HANDLE h, WORD type, WORD cat, DWORD id, void *sid, WORD n, DWORD dlen, const WCHAR **strs, void *data)
{
    if ((n && !strs) || (dlen && !data)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && !tt_mem_readable(strs, (size_t)n * sizeof(const WCHAR *))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<std::u16string> v;
    if (n && !tt::try_vec_grow(v, n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (WORD i = 0; i < n; i++) {
        const WCHAR *sp = nullptr;
        if (!tt_peek_copy(&sp, strs + i, sizeof sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (sp) {
            size_t slen = 0;
            if (!tt_safe_cwcsnlen(sp, 32768, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            std::u16string local;
            if (!tt::try_str_reset_resize(local, slen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (slen && !tt_peek_copy(&local[0], sp, slen * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            v.push_back(std::move(local));
        } else {
            v.emplace_back();
        }
    }
    return report(h, type, cat, id, sid, v, dlen, data);
}
static WINAPI BOOL tt_ReportEventA(HANDLE h, WORD type, WORD cat, DWORD id, void *sid, WORD n, DWORD dlen, const char **strs, void *data)
{
    if ((n && !strs) || (dlen && !data)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && !tt_mem_readable(strs, (size_t)n * sizeof(const char *))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<std::u16string> v;
    if (n && !tt::try_vec_grow(v, n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (WORD i = 0; i < n; i++) {
        const char *sp = nullptr;
        if (!tt_peek_copy(&sp, strs + i, sizeof sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (sp) {
            size_t slen = 0;
            if (!tt_safe_cstrnlen(sp, 32768, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            std::string local;
            if (!tt::try_str_reset_resize(local, slen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (slen && !tt_peek_copy(&local[0], sp, slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            tt::A16 w(local.c_str());
            if (!local.empty() && !w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            std::u16string u16;
            if (w.c_str()) {
                size_t wlen = tt_wcslen(w.c_str());
                if (!tt::try_str_reset_resize(u16, wlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (wlen) memcpy(&u16[0], w.c_str(), wlen * sizeof(char16_t));
            }
            v.push_back(std::move(u16));
        } else {
            v.emplace_back();
        }
    }
    return report(h, type, cat, id, sid, v, dlen, data);
}
static WINAPI BOOL tt_ReadEventLogW(HANDLE h, DWORD flags, DWORD off, void *buf, DWORD n, DWORD *read, DWORD *needed) { return read_log(h, flags, off, buf, n, read, needed, false); }
static WINAPI BOOL tt_ReadEventLogA(HANDLE h, DWORD flags, DWORD off, void *buf, DWORD n, DWORD *read, DWORD *needed) { return read_log(h, flags, off, buf, n, read, needed, true); }
/* the handle first, then the pointer (Win11 26100; Wine's tests expect XP's reverse order) */
static BOOL counts(HANDLE h, DWORD *out, bool oldest)
{
    tt::KeepErrno keep_errno;
    Use u(h);
    if (!u.e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || !tt_mem_writable(out, sizeof(*out))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    LogFile f;
    if (!open_handle_log(u.e, f, false, false)) { tt_set_last_error(f.err); return FALSE; }
    DWORD n = f.h.CurrentRecordNumber - f.h.OldestRecordNumber;
    DWORD val = !oldest ? n : n ? f.h.OldestRecordNumber : 0;   /* an empty log has no oldest record */
    if (!tt_poke_copy(out, &val, sizeof val)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetNumberOfEventLogRecords(HANDLE h, DWORD *count) { return counts(h, count, false); }
static WINAPI BOOL tt_GetOldestEventLogRecord(HANDLE h, DWORD *oldest) { return counts(h, oldest, true); }
/* write a standalone .evt backup of an open LogFile (CREATE_NEW: fails with ERROR_ALREADY_EXISTS) */
static BOOL write_backup_file(const LogFile &f, const char16_t *backup)
{
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto cf = lookup<cf_t>("kernel32", "CreateFileW"); auto wf = lookup<wf_t>("kernel32", "WriteFile"); auto ch = lookup<ch_t>("kernel32", "CloseHandle");
    if (!cf || !wf || !ch) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    HANDLE b = cf((const WCHAR *)backup, 0x40000000 /* GENERIC_WRITE */, 0, NULL, 1 /* CREATE_NEW */, 0x80, NULL);
    if (b == (HANDLE)(intptr_t)-1) { if (tt_get_last_error() == ERROR_FILE_EXISTS_) tt_set_last_error(ERROR_ALREADY_EXISTS_); return FALSE; }
    ELFHDR bh = f.h;
    DWORD live = f.h.EndOffset - f.h.StartOffset;
    bh.StartOffset = 48; bh.EndOffset = 48 + live;
    ELFEOF be = eof_of(bh);
    DWORD w = 0;
    bool ok = wf(b, &bh, sizeof bh, &w, NULL) && w == sizeof bh;
    std::vector<uint8_t> buf(1 << 20);
    for (DWORD d = 0; ok && d < live;) {
        DWORD k = live - d < buf.size() ? live - d : (DWORD)buf.size();
        ok = pread_all(f.fd, buf.data(), k, f.h.StartOffset + d) && wf(b, buf.data(), k, &w, NULL) && w == k;
        d += k;
    }
    ok = ok && wf(b, &be, sizeof be, &w, NULL) && w == sizeof be;
    DWORD e = tt_get_last_error();
    ch(b);
    if (!ok) {   /* no half backup, which would also make the next try fail with ERROR_ALREADY_EXISTS */
        static void *s_del;
        ((BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_del, "kernel32", "DeleteFileW"))((const WCHAR *)backup);
        tt_set_last_error(e == 112 /* ERROR_DISK_FULL */ ? e : 29 /* ERROR_WRITE_FAULT */);   /* (inferred) */
        return FALSE;
    }
    return TRUE;
}
/* the backup is the log as a .evt of its own (header, the records, the end record); an existing file is not
 * replaced (ERROR_ALREADY_EXISTS) */
static BOOL clear_log(HANDLE h, const char16_t *backup)
{
    tt::KeepErrno keep_errno;
    Use u(h);
    EvHandle *e = u.e;
    if (!e || e->is_backup) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::u16string bcopy;
    if (backup) {
        size_t blen = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)backup, 32768, &blen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt::try_str_reset_resize(bcopy, blen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (blen && !tt_peek_copy(&bcopy[0], backup, blen * sizeof(char16_t))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    LogFile f;
    if (!f.open(e->log, true, true)) { tt_set_last_error(f.err); return FALSE; }
    if (backup && !write_backup_file(f, bcopy.c_str())) return FALSE;
    ELFHDR n = f.h;
    n.StartOffset = n.EndOffset = 48;
    n.OldestRecordNumber = n.CurrentRecordNumber;   /* numbers go on, as on Vista and later */
    if (!f.replace_atomic(n, 48, 0, nullptr) || f.close() != 0) { tt_set_last_error(29); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ClearEventLogW(HANDLE h, const WCHAR *backup) { return clear_log(h, (const char16_t *)backup); }
static WINAPI BOOL tt_ClearEventLogA(HANDLE h, const char *backup)
{
    if (!backup) return clear_log(h, nullptr);
    size_t slen = 0;
    if (!tt_safe_cstrnlen(backup, 32768, &slen)) {
        Use u(h);
        tt_set_last_error((u.e && !u.e->is_backup) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    std::string bsnap;
    if (!tt::try_str_reset_resize(bsnap, slen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (slen && !tt_peek_copy(&bsnap[0], backup, slen)) {
        Use u(h);
        tt_set_last_error((u.e && !u.e->is_backup) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt::A16 b(bsnap.c_str());
    return clear_log(h, (const char16_t *)b.c_str());
}

static BOOL backup_log(HANDLE h, const char16_t *backup)
{
    tt::KeepErrno keep_errno;
    Use u(h);
    EvHandle *e = u.e;
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t blen = 0;
    if (!backup || !tt_safe_cwcsnlen((const WCHAR *)backup, 32768, &blen) || blen == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string bcopy;
    if (!tt::try_str_reset_resize(bcopy, blen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(&bcopy[0], backup, blen * sizeof(char16_t))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    LogFile f;
    if (!open_handle_log(e, f, false, false)) { tt_set_last_error(f.err); return FALSE; }
    return write_backup_file(f, bcopy.c_str());
}
static WINAPI BOOL tt_BackupEventLogW(HANDLE h, const WCHAR *backup) { return backup_log(h, (const char16_t *)backup); }
static WINAPI BOOL tt_BackupEventLogA(HANDLE h, const char *backup)
{
    if (!backup) return backup_log(h, nullptr);
    size_t slen = 0;
    if (!tt_safe_cstrnlen(backup, 32768, &slen) || slen == 0) {
        Use u(h);
        tt_set_last_error(u.e ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    std::string bsnap;
    if (!tt::try_str_reset_resize(bsnap, slen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(&bsnap[0], backup, slen)) {
        Use u(h);
        tt_set_last_error(u.e ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt::A16 b(bsnap.c_str());
    return backup_log(h, (const char16_t *)b.c_str());
}

static HANDLE open_backup_handle(const char16_t *server, const char16_t *file)
{
    tt::KeepErrno keep_errno;
    size_t flen = 0;
    if (!file || !tt_safe_cwcsnlen((const WCHAR *)file, 32768, &flen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (flen == 0) {
        tt_set_last_error(123u /* ERROR_INVALID_NAME */);
        return NULL;
    }
    std::u16string fsnap;
    if (!tt::try_str_reset_resize(fsnap, flen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!tt_peek_copy(&fsnap[0], file, flen * sizeof(char16_t))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (server) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)server, 260, &slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        char16_t sbuf[261] = {};
        if (slen && !tt_peek_copy(sbuf, server, slen * sizeof(char16_t))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        sbuf[slen] = 0;
        if (!local_server(sbuf)) { tt_set_last_error(RPC_S_SERVER_UNAVAILABLE_); return NULL; }
    }
    tt::U8 u8((const WCHAR *)fsnap.c_str());
    char *upath = tt_win_to_unix(u8.c_str());
    if (!upath) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
    std::string path = upath;
    free(upath);
    LogFile f;
    if (!f.open_backup(path)) { tt_set_last_error(f.err); return NULL; }
    EvHandle *e = new (std::nothrow) EvHandle();
    if (!e) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    e->is_backup = true;
    e->backup_path = std::move(path);
    e->source = std::move(fsnap);
    e->max = f.h.MaxSize ? f.h.MaxSize : (20u << 20);
    e->retention = f.h.Retention;
    bool added = false;
    {
        tt::ScopedLock l(lock);
        if (tt::try_vec_grow(handles, handles.size() + 1)) {
            handles.push_back(e);
            added = true;
        }
    }
    if (!added) { delete e; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return (HANDLE)e;
}
static WINAPI HANDLE tt_OpenBackupEventLogW(const WCHAR *server, const WCHAR *file)
{
    return open_backup_handle((const char16_t *)server, (const char16_t *)file);
}
static WINAPI HANDLE tt_OpenBackupEventLogA(const char *server, const char *file)
{
    size_t flen = 0;
    if (!file || !tt_safe_cstrnlen(file, 32768, &flen) || flen == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    std::string fsnap;
    if (!tt::try_str_reset_resize(fsnap, flen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!tt_peek_copy(&fsnap[0], file, flen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    char sbuf[261] = {};
    if (server) {
        size_t slen = 0;
        if (!tt_safe_cstrnlen(server, 260, &slen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
        if (slen && !tt_peek_copy(sbuf, server, slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        sbuf[slen] = 0;
    }
    tt::A16 s(server ? sbuf : nullptr), f(fsnap.c_str());
    return open_backup_handle(server ? (const char16_t *)s.c_str() : nullptr, (const char16_t *)f.c_str());
}

static WINAPI BOOL tt_GetEventLogInformation(HANDLE h, DWORD level, void *buf, DWORD size, DWORD *needed)
{
    tt::KeepErrno keep_errno;
    /* the handle before the level (Win11 26100; Wine's tests expect XP's reverse order) */
    Use u(h);
    EvHandle *e = u.e;
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (level != 0 /* EVENTLOG_FULL_INFO */) { tt_set_last_error(124 /* ERROR_INVALID_LEVEL */); return FALSE; }
    if (!buf || !needed || !tt_mem_writable(needed, sizeof(DWORD))) { tt_set_last_error(1780 /* RPC_X_NULL_REF_POINTER */); return FALSE; }
    DWORD req = sizeof(DWORD);
    if (size < sizeof(DWORD)) {
        if (!tt_poke_copy(needed, &req, sizeof req)) { tt_set_last_error(1780 /* RPC_X_NULL_REF_POINTER */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, sizeof(DWORD))) { tt_set_last_error(1780 /* RPC_X_NULL_REF_POINTER */); return FALSE; }
    LogFile f;
    if (!open_handle_log(e, f, false, false)) { tt_set_last_error(f.err); return FALSE; }
    DWORD live = f.h.EndOffset >= f.h.StartOffset ? (f.h.EndOffset - f.h.StartOffset) : 0;
    DWORD full = (e->retention == 0xFFFFFFFFu && (uint64_t)live + sizeof(ELFHDR) + sizeof(ELFEOF) >= e->max) ? 1u : 0u;
    if (!tt_mem_writable(needed, sizeof(DWORD)) || !tt_mem_writable(buf, sizeof(DWORD)) ||
        !tt_poke_copy(needed, &req, sizeof req) || !tt_poke_copy(buf, &full, sizeof full)) {
        tt_set_last_error(1780 /* RPC_X_NULL_REF_POINTER */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_NotifyChangeEventLog(HANDLE h, HANDLE evt)
{
    Use u(h);
    EvHandle *e = u.e;
    if (!e || e->is_backup) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD ev_access = 0;
    tt::Ref eo = tt_ref_rights(evt, TT_OBJ_EVENT, &ev_access);
    if (!eo) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ev_access && !(ev_access & 0x2u /* EVENT_MODIFY_STATE */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    tt_object *old = nullptr;
    {
        tt::ScopedLock l(lock);
        old = e->notify_evt;
        e->notify_evt = eo.release();
    }
    if (old) tt_object_release(old);
    return TRUE;
}

TT_EXPORTS("advapi32", eventlog,
    TT_X(RegisterEventSourceW), TT_X(RegisterEventSourceA), TT_X(DeregisterEventSource), TT_X(ReportEventW), TT_X(ReportEventA),
    TT_X(OpenEventLogW), TT_X(OpenEventLogA), TT_X(CloseEventLog), TT_X(ReadEventLogW), TT_X(ReadEventLogA),
    TT_X(GetNumberOfEventLogRecords), TT_X(GetOldestEventLogRecord), TT_X(ClearEventLogW), TT_X(ClearEventLogA),
    TT_X(BackupEventLogW), TT_X(BackupEventLogA), TT_X(OpenBackupEventLogW), TT_X(OpenBackupEventLogA),
    TT_X(GetEventLogInformation), TT_X(NotifyChangeEventLog))
