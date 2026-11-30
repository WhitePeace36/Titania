/*
 * Child processes and job objects.
 *
 * CreateProcessW starts another titania (/proc/self/exe) with posix_spawn. The child gets:
 *   - the exact command line and the complete environment block through a shared page (memfd at
 *     fd 3, TITANIA_SPAWN_FD=3); it writes its 32-bit exit code back there
 *   - stdin/stdout/stderr from STARTUPINFO's handles (STARTF_USESTDHANDLES) or the parent's
 *   - the working directory (Titania's current directory is the host's)
 * Every other descriptor is closed in the child: Titania handle values are per process, so
 * inheriting handles beyond the three standard ones is not supported.
 *
 * Process handles wrap a pidfd. One native thread waits on all pidfds with epoll and signals the
 * process object when the child ends (tt_obj_lock + tt_obj_wake_locked: plain futex code, it has no TEB).
 *
 * Job objects keep their member processes; KILL_ON_JOB_CLOSE terminates them when the last job
 * handle closes; TerminateJobObject terminates them all. Resource limits are recorded, not enforced.
 */
#include "titania.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <limits.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/futex.h>
#include <unistd.h>
#include <string>
#include <vector>

#ifndef P_PIDFD
#define P_PIDFD 3
#endif

extern char **environ;
extern char **tt_env;
extern int tt_env_n;
extern pthread_mutex_t tt_env_lock;

tt_spawn_shared *tt_spawn_info;
extern "C" void tt_crt_inherit_fds(const BYTE *blob, size_t size);
static bool need_crt_fds;   /* the C runtime descriptor table is restored after the inherited handles */
constexpr uint32_t SPAWN_MAGIC = 0x54545350;   /* "PSTT" */
constexpr DWORD STILL_ACTIVE_ = 259;

namespace {
typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
ws Wu(const char *s) { WCHAR *w = tt_u2w(s, -1); ws r((const char16_t *)w); free(w); return r; }
long futex(uint32_t *a, int op, uint32_t v) { return syscall(SYS_futex, a, op, v, NULL, NULL, 0); }   /* shared (not PRIVATE): crosses processes */
int pidfd_open(pid_t pid) { return (int)syscall(SYS_pidfd_open, pid, 0); }
int pidfd_kill(int fd, int sig) { return (int)syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0); }
}

/* ================================================================== child side */

static void monitor_add(tt_object *o);
/* handles crossing a process boundary (inheritance, DuplicateHandle through the broker): an
 * object as a record plus an fd, and back. Threads, ports, keys and the like stay home. */
static void monitor_add(tt_object *o);
bool tt_object_export(HANDLE h, tt_inherit_entry *e, int *fd_out, std::string *path)
{
    *fd_out = -1; path->clear();
    tt::Ref o = tt::handle(h, 0);
    if (!o) return false;
    *e = tt_inherit_entry();
    e->handle = (uint32_t)(uintptr_t)h; e->type = (uint32_t)o->type;
    e->pad = tt_handle_access(h);   /* granted access (sections): a read-only handle stays read-only */
    int src = -1;
    switch (o->type) {
    case TT_OBJ_FILE: {
        e->flags = (o->u.file.overlapped ? 1 : 0) | (o->u.file.append ? 2 : 0);
        extern bool tt_pipe_inherit_info(tt_object *o, int *fd, std::string *path, uint32_t *flags);
        if (o->u.file.pipe) {   /* named pipe end: a waiting server instance passes its listening socket */
            uint32_t pflags = 0;
            if (!tt_pipe_inherit_info(o.get(), &src, path, &pflags)) return false;
            e->flags |= pflags;
            break;
        }
        src = o->u.file.fd;
        if (o->u.file.path) *path = o->u.file.path;
        extern bool tt_share_info(tt_object *o, uint8_t *acc, uint8_t *deny);
        uint8_t acc, deny;   /* the receiver registers the open's share state too (share.cpp) */
        if (tt_share_info(o.get(), &acc, &deny)) e->flags |= 0x8000u | (uint32_t)acc << 8 | (uint32_t)deny << 11;
        break;
    }
    case TT_OBJ_MAPPING: src = o->u.mapping.fd; e->a = o->u.mapping.size; e->b = o->u.mapping.prot; break;
    case TT_OBJ_EVENT: case TT_OBJ_MUTEX: case TT_OBJ_SEMAPHORE: {
        tt_obj_lock(o.get());
        bool ok = tt_shobj_promote(o.get());
        tt_obj_unlock(o.get());
        if (ok) src = o->sh->fd;
        break;
    }
    case TT_OBJ_PROCESS: e->a = (uint64_t)o->u.process.pid; return true;
    default: return false;
    }
    if (src < 0) return false;
    *fd_out = fcntl(src, F_DUPFD_CLOEXEC, 1024);   /* our own copy: the object may go away meanwhile */
    return *fd_out >= 0;
}
/* takes the fd */
tt_object *tt_object_import(const tt_inherit_entry *e, int fd, const char *path)
{
    tt_object *o = NULL;
    switch (e->type) {
    case TT_OBJ_FILE:
        if (e->flags & 16) {   /* named pipe end */
            extern tt_object *tt_pipe_inherited(int fd, const char *path, uint32_t flags, bool overlapped);
            o = tt_pipe_inherited(fd, path, e->flags, e->flags & 1);
            break;
        }
        o = tt_object_new(TT_OBJ_FILE);
        o->u.file.fd = fd;
        o->u.file.overlapped = e->flags & 1; o->u.file.append = (e->flags & 2) != 0;
        if (path) o->u.file.path = strdup(path);
        if (e->flags & 0x8000u) { extern void tt_share_adopt(tt_object *o, uint8_t acc, uint8_t deny); tt_share_adopt(o, (e->flags >> 8) & 7, (e->flags >> 11) & 7); }
        break;
    case TT_OBJ_MAPPING:
        o = tt_object_new(TT_OBJ_MAPPING);
        o->u.mapping.fd = fd; o->u.mapping.size = e->a; o->u.mapping.prot = (DWORD)e->b;
        break;
    case TT_OBJ_EVENT: case TT_OBJ_MUTEX: case TT_OBJ_SEMAPHORE:
        o = tt_shobj_attach(fd);
        break;
    case TT_OBJ_PROCESS: {
        if ((pid_t)e->a == getpid()) { o = tt_object_new(TT_OBJ_PROCESS); o->u.process.pid = getpid(); o->u.process.pidfd = pidfd_open(getpid()); o->u.process.status = STILL_ACTIVE_; break; }
        int pfd = pidfd_open((pid_t)e->a);
        if (pfd < 0) break;
        o = tt_object_new(TT_OBJ_PROCESS);
        o->u.process.pid = (pid_t)e->a; o->u.process.pidfd = pfd; o->u.process.status = STILL_ACTIVE_;
        monitor_add(o);
        break;
    }
    }
    if (!o && fd >= 0) close(fd);
    return o;
}

void tt_spawn_child_init(void)
{
    const char *fd_s = getenv("TITANIA_SPAWN_FD");
    if (!fd_s) return;
    int fd = atoi(fd_s);
    unsetenv("TITANIA_SPAWN_FD");   /* not for our own children */
    struct stat st;
    if (fstat(fd, &st) || st.st_size < (off_t)sizeof(tt_spawn_shared)) return;
    void *m = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED || ((tt_spawn_shared *)m)->magic != SPAWN_MAGIC) return;
    tt_spawn_info = (tt_spawn_shared *)m;
    if (tt_spawn_info->flags & TT_SPAWN_ELEVATED) tt_elevated = true;
    need_crt_fds = tt_spawn_info->size >= sizeof(tt_spawn_shared) && tt_spawn_info->reserved2_size;

    TT_TRACE("started by CreateProcess: %u inherited handles\n", tt_spawn_info->inherit_count);
    /* inherited handles, at the values the parent used, before anything else allocates one */
    const tt_inherit_entry *e = (const tt_inherit_entry *)((const BYTE *)m + tt_spawn_info->inherit_off);
    /* the C runtime's inherited descriptors need their numbers: inherited handles that arrived there move up */
    const BYTE *crt = need_crt_fds ? (const BYTE *)m + tt_spawn_info->reserved2_off : NULL;
    int crt_count = 0;
    if (crt) { memcpy(&crt_count, crt, sizeof crt_count); if (crt_count < 0 || (size_t)crt_count * (1 + sizeof(HANDLE)) + sizeof(int) > tt_spawn_info->reserved2_size) crt_count = 0; }
    for (uint32_t i = 0; tt_spawn_info->inherit_off && i < tt_spawn_info->inherit_count; i++, e++) {
        int ifd = e->type == TT_OBJ_PROCESS ? -1 : 4 + (int)e->fd_slot;
        if (ifd >= 3 && ifd < crt_count && (crt[sizeof(int) + ifd] & 0x01)) {
            int nfd = fcntl(ifd, F_DUPFD_CLOEXEC, crt_count > 256 ? crt_count : 256);
            if (nfd >= 0) { close(ifd); ifd = nfd; }
        }
        if (ifd >= 0) fcntl(ifd, F_SETFD, FD_CLOEXEC);
        tt_object *o = tt_object_import(e, ifd, e->path_off ? (const char *)m + e->path_off : NULL);
        if (o && !tt_handle_install((HANDLE)(uintptr_t)e->handle, o, 1)) tt_object_release(o);
        else if (o && e->pad) tt_handle_set_access((HANDLE)(uintptr_t)e->handle, e->pad);
    }
    if (need_crt_fds) {   /* CRT descriptors at their numbers, from the handles just installed */
        tt_crt_inherit_fds((const BYTE *)m + tt_spawn_info->reserved2_off, tt_spawn_info->reserved2_size);
    }
}
void tt_spawn_child_wait_resume(void)
{
    if (!tt_spawn_info) return;
    while (__atomic_load_n(&tt_spawn_info->suspended, __ATOMIC_ACQUIRE)) futex(&tt_spawn_info->suspended, FUTEX_WAIT, 1);
}

/* ================================================================== exit monitor (native thread) */

static int monitor_epoll = -1;
static pthread_mutex_t monitor_lock = PTHREAD_MUTEX_INITIALIZER;

static DWORD exit_code_of(tt_object *o, const siginfo_t *si, bool have_si)
{
    tt_spawn_shared *sh = o->u.process.shared;
    if (sh) {
        uint32_t e;
        while ((e = __atomic_load_n(&sh->exited, __ATOMIC_ACQUIRE)) == 2) sched_yield();   /* a claimed end is publishing its code */
        if (e) return sh->exit_code;
    }
    if (!have_si) return 0;   /* not our child: Windows would know, Linux does not tell */
    if (si->si_code == CLD_EXITED) return (DWORD)si->si_status;
    switch (si->si_status) {
    case SIGSEGV: case SIGBUS: return 0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    case SIGILL: return 0xC000001D;                 /* STATUS_ILLEGAL_INSTRUCTION */
    case SIGFPE: return 0xC0000094;                 /* STATUS_INTEGER_DIVIDE_BY_ZERO */
    case SIGABRT: return 3;                         /* abort() */
    case SIGINT: return 0xC000013A;                 /* STATUS_CONTROL_C_EXIT */
    default: return 1;
    }
}
static void jobs_process_exited(tt_object *o, DWORD code);
static void *monitor_main(void *)
{
    pthread_setname_np(pthread_self(), "tt-children");
    for (;;) {
        struct epoll_event ev[16];
        int n = epoll_wait(monitor_epoll, ev, 16, -1);
        if (n < 0) { if (errno == EINTR) continue; return NULL; }
        for (int i = 0; i < n; i++) {
            tt_object *o = (tt_object *)ev[i].data.ptr;
            siginfo_t si = {};
            bool have = waitid((idtype_t)P_PIDFD, (id_t)o->u.process.pidfd, &si, WEXITED) == 0;
            epoll_ctl(monitor_epoll, EPOLL_CTL_DEL, o->u.process.pidfd, NULL);
            DWORD code = exit_code_of(o, &si, have);
            TT_TRACE("child %d ended: exit code %#x%s\n", (int)o->u.process.pid, code, have && si.si_code != CLD_EXITED ? " (signal)" : "");
            tt_obj_lock(o);
            o->u.process.status = code;
            o->u.process.exited = true;
            tt_obj_wake_locked(o);
            tt_obj_unlock(o);
            jobs_process_exited(o, code);
            tt_object_release(o);   /* the monitor's reference */
        }
    }
}
/* takes a reference for the monitor */
static void monitor_add(tt_object *o)
{
    pthread_mutex_lock(&monitor_lock);
    if (monitor_epoll < 0) {
        monitor_epoll = epoll_create1(EPOLL_CLOEXEC);
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 64 << 10);
        pthread_create(&th, &a, monitor_main, NULL);
        pthread_attr_destroy(&a);
    }
    pthread_mutex_unlock(&monitor_lock);
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    struct epoll_event ev = {}; ev.events = EPOLLIN; ev.data.ptr = o;
    if (epoll_ctl(monitor_epoll, EPOLL_CTL_ADD, o->u.process.pidfd, &ev)) tt_object_release(o);
}

void tt_process_object_destroy(tt_object *o)
{
    if (o->u.process.pidfd >= 0) close(o->u.process.pidfd);
    if (o->u.process.shared) munmap(o->u.process.shared, o->u.process.shared->size);
}

/* ================================================================== CreateProcess */

namespace {
struct STARTUPINFOW_ { DWORD cb; WCHAR *lpReserved, *lpDesktop, *lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
                       WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError; };
struct PROCESS_INFORMATION_ { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; };
TT_ASSERT64(sizeof(STARTUPINFOW_) == 104 && sizeof(PROCESS_INFORMATION_) == 24, "process structs");

bool is_pe(const std::string &unix_path)
{
    int fd = open(unix_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char mz[2] = {}; bool ok = read(fd, mz, 2) == 2 && mz[0] == 'M' && mz[1] == 'Z';
    close(fd);
    return ok;
}
bool exists_file(const ws &win, std::string &unix_out)
{
    char *u = tt_w2u((const WCHAR *)win.c_str(), -1), *x = tt_win_to_unix(u); free(u);
    if (!x) return false;
    struct stat st; bool ok = !stat(x, &st) && S_ISREG(st.st_mode);
    if (ok) unix_out = x;
    free(x);
    return ok;
}
/* CreateProcess's search: the parent's image directory, the current directory, system32, the Windows
 * directory, then PATH; ".exe" is appended when the name has no extension */
bool find_exe(ws name, std::string &unix_out)
{
    if (name.empty()) return false;
    size_t slash = name.find_last_of(u"\\/");
    if (name.find(u'.', slash == ws::npos ? 0 : slash) == ws::npos) name += u".exe";
    bool has_dir = slash != ws::npos || (name.size() > 1 && name[1] == u':');
    if (has_dir) return exists_file(name, unix_out);
    std::vector<ws> dirs;
    if (tt_main_module && tt_main_module->win_path) { ws p = W(tt_main_module->win_path); size_t s = p.find_last_of(u'\\'); if (s != ws::npos) dirs.push_back(p.substr(0, s)); }
    dirs.push_back(u".");
    dirs.push_back(u"C:\\windows\\system32");
    dirs.push_back(u"C:\\windows");
    char *path = tt_env_get("PATH");
    if (path) {
        ws p = Wu(path); free(path);
        size_t a = 0;
        while (a <= p.size()) { size_t b = p.find(u';', a); if (b == ws::npos) b = p.size(); if (b > a) dirs.push_back(p.substr(a, b - a)); a = b + 1; }
    }
    for (const ws &d : dirs) if (exists_file(d + u"\\" + name, unix_out)) return true;
    return false;
}
/* the program from the command line: a quoted first token, or the shortest space-separated
 * prefix that names a file ("C:\Program Files\x.exe a" tries "C:\Program" first) */
bool program_from_cmdline(const ws &cmd, std::string &unix_out)
{
    size_t i = 0; while (i < cmd.size() && (cmd[i] == u' ' || cmd[i] == u'\t')) i++;
    if (i < cmd.size() && cmd[i] == u'"') {
        size_t e = cmd.find(u'"', i + 1);
        return find_exe(cmd.substr(i + 1, e == ws::npos ? ws::npos : e - i - 1), unix_out);
    }
    for (size_t e = i; ; ) {
        e = cmd.find_first_of(u" \t", e);
        if (find_exe(cmd.substr(i, e == ws::npos ? ws::npos : e - i), unix_out)) return true;
        if (e == ws::npos) return false;
        while (e < cmd.size() && (cmd[e] == u' ' || cmd[e] == u'\t')) e++;
    }
}
int fd_of(HANDLE h)
{
    if (!h || h == (HANDLE)(LONG_PTR)-1) return -1;
    if (h == (HANDLE)(LONG_PTR)-10 || h == (HANDLE)(LONG_PTR)-11 || h == (HANDLE)(LONG_PTR)-12) h = tt_std_handle(-(int)(LONG_PTR)h - 10);
    tt::Ref o = tt::handle(h, 0);
    if (!o) return -1;
    if (o->type == TT_OBJ_FILE) return o->u.file.fd;
    return -1;
}
ws env_block_of_parent()
{
    ws b;
    pthread_mutex_lock(&tt_env_lock);
    for (int i = 0; i < tt_env_n; i++) { b += Wu(tt_env[i]); b += u'\0'; }
    pthread_mutex_unlock(&tt_env_lock);
    if (b.empty()) b += u'\0';
    b += u'\0';
    return b;
}
ws env_block_from(const void *env, bool unicode)
{
    ws b;
    if (unicode) {
        const char16_t *p = (const char16_t *)env;
        while (*p) { size_t n = std::char_traits<char16_t>::length(p); b.append(p, n + 1); p += n + 1; }
    } else {
        const char *p = (const char *)env;
        while (*p) { size_t n = strlen(p); b += Wu(p); b += u'\0'; p += n + 1; }
    }
    if (b.empty()) b += u'\0';
    b += u'\0';
    return b;
}
std::vector<tt_object *> children;   /* for OpenProcess on our own children */
pthread_mutex_t children_lock = PTHREAD_MUTEX_INITIALIZER;
} // namespace

static WINAPI BOOL tt_CreateProcessW(const WCHAR *app, WCHAR *cmdline, void *pattr, void *tattr, BOOL inherit, DWORD flags,
                                     void *env, const WCHAR *dir, STARTUPINFOW_ *si, PROCESS_INFORMATION_ *pi)
{
    (void)pattr; (void)tattr; (void)inherit;
    if (!pi || (!app && !cmdline)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ws cmd = cmdline ? W(cmdline) : u"\"" + W(app) + u"\"";
    if (tt_debug) { char *a = app ? tt_w2u(app, -1) : NULL, *c = tt_w2u((const WCHAR *)cmd.c_str(), -1); tt_log("CreateProcess(app=%s, cmd=%s, flags=%#x)\n", a ? a : "(null)", c, flags); free(a); free(c); }
    std::string exe;
    if (app ? !find_exe(W(app), exe) : !program_from_cmdline(cmd, exe)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    { extern void tt_registry_save(void); tt_registry_save(); }   /* the child reads the registry as it is now */
    if (!is_pe(exe)) { tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */); return FALSE; }
    std::string cwd;
    if (dir) {
        char *u = tt_w2u(dir, -1), *x = tt_win_to_unix(u); free(u);
        struct stat st;
        if (!x || stat(x, &st) || !S_ISDIR(st.st_mode)) { free(x); tt_set_last_error(267 /* ERROR_DIRECTORY */); return FALSE; }
        cwd = x; free(x);
    }

    /* inherited handles: the explicit PROC_THREAD_ATTRIBUTE_HANDLE_LIST or every inheritable one */
    std::vector<tt_inherit_entry> inh;
    std::vector<int> inh_fds;        /* temporary high copies, one per fd_slot */
    std::string inh_paths;           /* NUL-separated, offsets relative to the table end */
    if (inherit) {
        std::vector<HANDLE> hs;
        bool listed = false;
        if ((flags & 0x80000 /* EXTENDED_STARTUPINFO_PRESENT */) && si && si->cb >= sizeof(STARTUPINFOW_) + sizeof(void *)) {
            struct attr_list_ { DWORD count, used; struct { DWORD_PTR attr; void *value; SIZE_T size; } a[1]; };
            const attr_list_ *al = *(attr_list_ *const *)((const BYTE *)si + sizeof(STARTUPINFOW_));   /* STARTUPINFOEX.lpAttributeList */
            for (DWORD i = 0; al && i < al->used; i++)
                if (al->a[i].attr == 0x20002 /* PROC_THREAD_ATTRIBUTE_HANDLE_LIST */) {
                    listed = true;
                    for (SIZE_T k = 0; k < al->a[i].size / sizeof(HANDLE); k++) hs.push_back(((HANDLE *)al->a[i].value)[k]);
                }
        }
        if (!listed) { HANDLE buf[4096]; int n = tt_handle_enum(buf, 4096, true); hs.assign(buf, buf + n); }
        for (HANDLE h : hs) {
            tt_inherit_entry e; int fd; std::string path;
            if ((uintptr_t)h & 3 || !tt_object_export(h, &e, &fd, &path)) continue;
            if (!path.empty()) { e.path_off = (uint32_t)inh_paths.size() + 1; inh_paths += path; inh_paths += '\0'; }
            if (fd >= 0) { e.fd_slot = (uint32_t)inh_fds.size(); inh_fds.push_back(fd); }
            inh.push_back(e);
        }
    }

    /* the shared page */
    ws envb = env ? env_block_from(env, flags & 0x400 /* CREATE_UNICODE_ENVIRONMENT */) : env_block_of_parent();
    uint32_t hdr = (sizeof(tt_spawn_shared) + 15) & ~15u;
    uint32_t inh_off = (hdr + (uint32_t)(cmd.size() + 1) * 2 + (uint32_t)envb.size() * 2 + 7) & ~7u;
    uint32_t r2_size = si && si->cbReserved2 && si->lpReserved2 ? si->cbReserved2 : 0;
    uint32_t size = inh_off + (uint32_t)(inh.size() * sizeof(tt_inherit_entry)) + (uint32_t)inh_paths.size() + 1;
    uint32_t r2_off = (size + 7) & ~7u;
    if (r2_size) size = r2_off + r2_size;
    int mfd = memfd_create("titania-spawn", MFD_CLOEXEC);
    if (mfd < 0 || ftruncate(mfd, size)) { if (mfd >= 0) close(mfd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt_spawn_shared *sh = (tt_spawn_shared *)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (sh == MAP_FAILED) { close(mfd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sh->magic = SPAWN_MAGIC; sh->size = size;
    sh->suspended = (flags & 0x4 /* CREATE_SUSPENDED */) ? 1 : 0;
    sh->cmdline_off = hdr; sh->cmdline_chars = (uint32_t)cmd.size();
    memcpy((BYTE *)sh + hdr, cmd.c_str(), (cmd.size() + 1) * 2);
    sh->env_off = hdr + (uint32_t)(cmd.size() + 1) * 2; sh->env_chars = (uint32_t)envb.size();
    memcpy((BYTE *)sh + sh->env_off, envb.data(), envb.size() * 2);
    sh->inherit_off = inh_off; sh->inherit_count = (uint32_t)inh.size();
    sh->flags = (tt_elevated || tt_spawn_elevate) ? TT_SPAWN_ELEVATED : 0;
    uint32_t paths_base = inh_off + (uint32_t)(inh.size() * sizeof(tt_inherit_entry));
    for (tt_inherit_entry &e : inh) if (e.path_off) e.path_off = paths_base + e.path_off - 1;
    if (!inh.empty()) memcpy((BYTE *)sh + inh_off, inh.data(), inh.size() * sizeof(tt_inherit_entry));
    if (!inh_paths.empty()) memcpy((BYTE *)sh + paths_base, inh_paths.data(), inh_paths.size());
    if (r2_size) { memcpy((BYTE *)sh + r2_off, si->lpReserved2, r2_size); sh->reserved2_off = r2_off; sh->reserved2_size = r2_size; }

    /* descriptors: 0-2, the shared page at 3, inherited objects at 4.., nothing else */
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    int std_fd[3] = { 0, 1, 2 }, std_tmp[3] = { -1, -1, -1 };
    if (si && (si->dwFlags & 0x100 /* STARTF_USESTDHANDLES */)) { std_fd[0] = fd_of(si->hStdInput); std_fd[1] = fd_of(si->hStdOutput); std_fd[2] = fd_of(si->hStdError); }
    else if (inherit)   /* the parent's current std handles (SetStdHandle), when the child inherits them */
        for (int i = 0; i < 3; i++) {
            HANDLE h = tt_std_handle(i);
            int f = h && (tt_handle_flags(h) & 1 /* HANDLE_FLAG_INHERIT */) ? fd_of(h) : -1;
            if (f >= 0) std_fd[i] = f;
        }
    /* the dup2s run in order: a source among 0-2 that an earlier one overwrites goes through a copy */
    for (int i = 0; i < 3; i++)
        if (std_fd[i] >= 0 && std_fd[i] < 3 && std_fd[i] != i && (std_tmp[i] = fcntl(std_fd[i], F_DUPFD_CLOEXEC, 3)) >= 0) std_fd[i] = std_tmp[i];
    auto close_std_tmp = [&std_tmp]() { for (int f : std_tmp) if (f >= 0) close(f); };
    for (int i = 0; i < 3; i++) {
        if (std_fd[i] < 0) posix_spawn_file_actions_addopen(&fa, i, "/dev/null", i ? O_WRONLY : O_RDONLY, 0);
        else if (std_fd[i] != i) posix_spawn_file_actions_adddup2(&fa, std_fd[i], i);
    }
    posix_spawn_file_actions_adddup2(&fa, mfd, 3);
    for (size_t i = 0; i < inh_fds.size(); i++) posix_spawn_file_actions_adddup2(&fa, inh_fds[i], 4 + (int)i);
    posix_spawn_file_actions_addclosefrom_np(&fa, 4 + (int)inh_fds.size());
    if (!cwd.empty()) posix_spawn_file_actions_addchdir_np(&fa, cwd.c_str());

    std::vector<char *> envp;
    for (char **e = environ; *e; e++) if (strncmp(*e, "TITANIA_SPAWN_FD=", 17)) envp.push_back(*e);
    char spawn_fd[] = "TITANIA_SPAWN_FD=3";
    envp.push_back(spawn_fd); envp.push_back(NULL);
    char self[PATH_MAX]; ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
    if (sl <= 0) { close_std_tmp(); tt_set_last_error(ERROR_FILE_NOT_FOUND); munmap(sh, size); close(mfd); return FALSE; }
    self[sl] = 0;
    char arg0[] = "titania";
    char *argv[] = { arg0, (char *)exe.c_str(), NULL };
    pid_t pid;
    int r = posix_spawn(&pid, self, &fa, NULL, argv, envp.data());
    posix_spawn_file_actions_destroy(&fa);
    close_std_tmp();
    close(mfd);
    for (int f : inh_fds) close(f);
    if (r) { munmap(sh, size); tt_set_last_error(r == ENOENT ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED); return FALSE; }
    TT_TRACE("CreateProcess: pid %d %s\n", pid, exe.c_str());

    tt_object *o = tt_object_new(TT_OBJ_PROCESS);
    o->u.process.pid = pid; o->u.process.pidfd = pidfd_open(pid); o->u.process.shared = sh;
    o->u.process.status = STILL_ACTIVE_;
    monitor_add(o);
    __atomic_add_fetch(&o->refs, 2, __ATOMIC_ACQ_REL);   /* the thread handle and the children list */
    {
        tt::ScopedLock l(children_lock);
        for (size_t i = 0; i < children.size(); )   /* drop children that have ended */
            if (children[i]->u.process.exited) { tt_object_release(children[i]); children[i] = children.back(); children.pop_back(); } else i++;
        children.push_back(o);
    }
    pi->hProcess = tt_handle_alloc(o);
    pi->hThread = tt_handle_alloc(o);   /* the child's main thread: same object (it ends with the process) */
    pi->dwProcessId = (DWORD)pid;
    pi->dwThreadId = (DWORD)pid;   /* the main thread's Linux tid is the pid */
    return TRUE;
}
static WINAPI BOOL tt_CreateProcessA(const char *app, char *cmdline, void *pattr, void *tattr, BOOL inherit, DWORD flags,
                                     void *env, const char *dir, STARTUPINFOW_ *si, PROCESS_INFORMATION_ *pi)
{
    WCHAR *a = app ? tt_u2w(app, -1) : NULL, *c = cmdline ? tt_u2w(cmdline, -1) : NULL, *d = dir ? tt_u2w(dir, -1) : NULL;
    BOOL r = tt_CreateProcessW(a, c, pattr, tattr, inherit, flags, env, d, si, pi);   /* STARTUPINFOA: same layout for what is read; CREATE_UNICODE_ENVIRONMENT holds for the A variant too */
    free(a); free(c); free(d);
    return r;
}

bool tt_spawn_resume(HANDLE h, DWORD *prev)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o || !o->u.process.shared) return false;
    uint32_t was = __atomic_exchange_n(&o->u.process.shared->suspended, 0, __ATOMIC_ACQ_REL);
    if (was) futex(&o->u.process.shared->suspended, FUTEX_WAKE, 1);
    if (prev) *prev = was;
    return true;
}

static WINAPI BOOL tt_GetExitCodeProcess(HANDLE h, DWORD *code)
{
    if (!code) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h == (HANDLE)(LONG_PTR)-1) { *code = STILL_ACTIVE_; return TRUE; }
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_obj_lock(o.get());
    *code = o->u.process.exited ? o->u.process.status : STILL_ACTIVE_;
    tt_obj_unlock(o.get());
    return TRUE;
}
/* the exit code is published before the kill, so the monitor reports it */
bool tt_spawn_terminate(HANDLE h, UINT code)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) return false;
    if (o->u.process.pid == getpid()) tt_exit_process((int)code);   /* a handle to ourselves */
    TT_TRACE("TerminateProcess: pid %d refs %d shared %p exited %d\n", (int)o->u.process.pid, o->refs, (void *)o->u.process.shared, (int)o->u.process.exited);
    if (o->u.process.exited) return true;
    if (o->u.process.shared && !tt_spawn_claim_exit(o->u.process.shared, code)) return true;   /* it ended first: its code stays */
    if (o->u.process.pidfd >= 0) pidfd_kill(o->u.process.pidfd, SIGKILL); else kill(o->u.process.pid, SIGKILL);
    return true;
}
DWORD tt_spawn_pid(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return o ? (DWORD)o->u.process.pid : 0;
}
/* our own children share their exit page; any other live process gets a pidfd-backed handle */
HANDLE tt_spawn_open(DWORD pid)
{
    if (pid == (DWORD)getpid()) {   /* a real handle to ourselves (never signalled while we run; inheritable) */
        tt_object *o = tt_object_new(TT_OBJ_PROCESS);
        o->u.process.pid = getpid(); o->u.process.pidfd = pidfd_open(getpid()); o->u.process.status = STILL_ACTIVE_;
        return tt_handle_alloc(o);
    }
    {
        tt::ScopedLock l(children_lock);
        for (tt_object *c : children) if ((DWORD)c->u.process.pid == pid && !c->u.process.exited) { __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL); return tt_handle_alloc(c); }
    }
    int fd = pidfd_open((pid_t)pid);
    if (fd < 0) return NULL;
    tt_object *o = tt_object_new(TT_OBJ_PROCESS);
    o->u.process.pid = (pid_t)pid; o->u.process.pidfd = fd; o->u.process.status = STILL_ACTIVE_;
    monitor_add(o);
    return tt_handle_alloc(o);
}

/* ================================================================== job objects */

namespace {
/* procs: the running members (one reference each); a member that ends leaves the list but keeps the
 * job's id, so IsProcessInJob still names the job (Windows: the process object points at its job) */
struct job { std::vector<tt_object *> procs; bool has_self = false; DWORD limit_flags = 0; tt_object *port = NULL; ULONG_PTR key = 0; uint32_t id = 0; DWORD total = 0; };
std::vector<job *> all_jobs;   /* under job_lock */
uint32_t job_serial;           /* under job_lock */
pthread_mutex_t job_lock = PTHREAD_MUTEX_INITIALIZER;
enum { JOB_MSG_ACTIVE_PROCESS_ZERO = 4, JOB_MSG_NEW_PROCESS = 6, JOB_MSG_EXIT_PROCESS = 7, JOB_MSG_ABNORMAL_EXIT_PROCESS = 8 };
void job_post(job *j, DWORD msg, ULONG_PTR pid) { if (j->port) tt_iocp_post(j->port, j->key, (void *)pid, 0, msg); }
void job_destroy(void *p)
{
    job *j = (job *)p;
    { tt::ScopedLock l(job_lock); for (size_t i = 0; i < all_jobs.size(); i++) if (all_jobs[i] == j) { all_jobs[i] = all_jobs.back(); all_jobs.pop_back(); break; } }
    if (j->port) tt_object_release(j->port);
    for (tt_object *o : j->procs) {
        if ((j->limit_flags & 0x2000 /* KILL_ON_JOB_CLOSE */) && !o->u.process.exited)
            if ((!o->u.process.shared || tt_spawn_claim_exit(o->u.process.shared, 0)) && o->u.process.pidfd >= 0) pidfd_kill(o->u.process.pidfd, SIGKILL);
        tt_object_release(o);
    }
    delete j;
}
job *job_of(HANDLE h, tt::Ref &ref)
{
    ref = tt::handle(h, TT_OBJ_CUSTOM);
    return ref && ref->u.custom.kind == 'J' ? (job *)ref->u.custom.data : NULL;
}
}
/* the monitor thread (native, no TEB) reports a child's end to the jobs that contain it */
static void jobs_process_exited(tt_object *o, DWORD code)
{
    tt::ScopedLock l(job_lock);
    for (job *j : all_jobs) {
        bool member = false; int alive = 0;
        for (size_t i = 0; i < j->procs.size(); )
            if (j->procs[i] == o) { member = true; j->procs[i] = j->procs.back(); j->procs.pop_back(); tt_object_release(o); }   /* the monitor holds another */
            else { if (!j->procs[i]->u.process.exited) alive++; i++; }
        if (!member) continue;
        job_post(j, code >= 0xC0000000 ? JOB_MSG_ABNORMAL_EXIT_PROCESS : JOB_MSG_EXIT_PROCESS, (ULONG_PTR)o->u.process.pid);
        if (!alive && !j->has_self) job_post(j, JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
    }
}
static WINAPI HANDLE tt_CreateJobObjectW(void *sa, const WCHAR *name)
{
    (void)sa; (void)name;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    job *j = new job();
    o->u.custom.kind = 'J'; o->u.custom.data = j; o->u.custom.destroy = job_destroy;
    { tt::ScopedLock l(job_lock); j->id = ++job_serial; all_jobs.push_back(j); }
    return tt_handle_alloc(o);
}
static WINAPI HANDLE tt_CreateJobObjectA(void *sa, const char *name) { (void)name; return tt_CreateJobObjectW(sa, NULL); }
static WINAPI HANDLE tt_OpenJobObjectW(DWORD access, BOOL inherit, const WCHAR *name) { (void)access; (void)inherit; (void)name; tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
static WINAPI BOOL tt_AssignProcessToJobObject(HANDLE jh, HANDLE ph)
{
    tt::Ref jr; job *j = job_of(jh, jr);
    if (!j) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock l(job_lock);
    if (ph == (HANDLE)(LONG_PTR)-1) { j->has_self = true; return TRUE; }
    tt_object *o = tt_handle_get(ph, TT_OBJ_PROCESS);   /* the job keeps this reference while it runs */
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (o->u.process.job_id == j->id) { tt_object_release(o); return TRUE; }   /* already a member */
    o->u.process.job_id = j->id;
    j->total++;
    job_post(j, JOB_MSG_NEW_PROCESS, (ULONG_PTR)o->u.process.pid);
    tt_obj_lock(o);   /* the monitor sets exited under the object lock, then reports to the jobs */
    bool gone = o->u.process.exited;
    if (!gone) j->procs.push_back(o);
    tt_obj_unlock(o);
    if (gone) {   /* already gone: report it like the monitor would */
        job_post(j, JOB_MSG_EXIT_PROCESS, (ULONG_PTR)o->u.process.pid);
        bool alive = false; for (tt_object *m : j->procs) if (!m->u.process.exited) alive = true;
        if (!alive && !j->has_self) job_post(j, JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
        tt_object_release(o);
    }
    return TRUE;
}
static WINAPI BOOL tt_IsProcessInJob(HANDLE ph, HANDLE jh, BOOL *result)
{
    if (!result) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *result = FALSE;
    if (!jh) return TRUE;   /* "any job": Titania processes start outside jobs */
    tt::Ref jr; job *j = job_of(jh, jr);
    if (!j) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock l(job_lock);
    if (ph == (HANDLE)(LONG_PTR)-1) { *result = j->has_self; return TRUE; }
    tt::Ref p = tt::handle(ph, TT_OBJ_PROCESS);
    if (p && p->u.process.job_id == j->id) *result = TRUE;   /* also once it has ended */
    return TRUE;
}
/* JOBOBJECT_BASIC_LIMIT_INFORMATION.LimitFlags is at offset 16 in both the basic (2) and extended (9) classes */
static WINAPI BOOL tt_SetInformationJobObject(HANDLE jh, int cls, void *info, DWORD len)
{
    tt::Ref jr; job *j = job_of(jh, jr);
    if (!j) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (cls == 7) {   /* JOBOBJECT_ASSOCIATE_COMPLETION_PORT: { CompletionKey, CompletionPort } */
        if (!info || len < 2 * sizeof(void *)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        tt_object *p = tt_handle_get(*(HANDLE *)((BYTE *)info + sizeof(void *)), TT_OBJ_IOCP);
        if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt::ScopedLock l(job_lock);
        if (j->port) tt_object_release(j->port);
        j->port = p; j->key = *(ULONG_PTR *)info;
        return TRUE;
    }
    if (cls == 2 || cls == 9) {
        if (!info || len < (cls == 2 ? (TT_64 ? 64u : 48u) : (TT_64 ? 144u : 112u))) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        j->limit_flags = *(DWORD *)((BYTE *)info + 16);
    }
    return TRUE;   /* other classes (UI restrictions, CPU rates, completion ports) are accepted */
}
/* JOBOBJECT_BASIC_LIMIT_INFORMATION / _EXTENDED_: 64 / 144 bytes on x64, 48 / 112 on x86 (LimitFlags at 16 on both) */
static const DWORD JOB_BASIC_LIMIT = TT_64 ? 64 : 48, JOB_EXT_LIMIT = TT_64 ? 144 : 112;
static WINAPI BOOL tt_QueryInformationJobObject(HANDLE jh, int cls, void *info, DWORD len, DWORD *ret)
{
    tt::Ref jr; job *j = jh ? job_of(jh, jr) : NULL;
    if (jh && !j) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BYTE *b = (BYTE *)info;
    auto need = [&](DWORD n) { if (ret) *ret = n; if (!b || len < n) { tt_set_last_error(ERROR_BAD_LENGTH); return false; } memset(b, 0, n); return true; };
    tt::ScopedLock l(job_lock);
    switch (cls) {
    case 1:   /* basic accounting: TotalProcesses, ActiveProcesses */
        if (!need(48)) return FALSE;
        if (j) { *(DWORD *)(b + 36) = j->total + j->has_self; *(DWORD *)(b + 40) = (DWORD)j->procs.size() + j->has_self; }
        return TRUE;
    case 2: if (!need(JOB_BASIC_LIMIT)) return FALSE; if (j) *(DWORD *)(b + 16) = j->limit_flags; return TRUE;
    case 9: if (!need(JOB_EXT_LIMIT)) return FALSE; if (j) *(DWORD *)(b + 16) = j->limit_flags; return TRUE;
    case 3: {   /* JOBOBJECT_BASIC_PROCESS_ID_LIST */
        const DWORD E = sizeof(ULONG_PTR);
        DWORD n = j ? (DWORD)j->procs.size() + j->has_self : 0, fit = len >= 8 ? (len - 8) / E : 0;
        if (ret) *ret = 8 + E * n;
        if (!b || len < 8) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        ((DWORD *)b)[0] = n; ((DWORD *)b)[1] = n < fit ? n : fit;
        DWORD k = 0;
        if (j && j->has_self && k < fit) ((ULONG_PTR *)(b + 8))[k++] = (ULONG_PTR)getpid();
        if (j) for (tt_object *o : j->procs) if (k < fit) ((ULONG_PTR *)(b + 8))[k++] = (ULONG_PTR)o->u.process.pid;
        if (fit < n) { tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
        return TRUE;
    }
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
}
static WINAPI BOOL tt_TerminateJobObject(HANDLE jh, UINT code)
{
    tt::Ref jr; job *j = job_of(jh, jr);
    if (!j) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::vector<tt_object *> procs;
    { tt::ScopedLock l(job_lock); procs = j->procs; }
    for (tt_object *o : procs) {
        if (o->u.process.exited) continue;
        if (o->u.process.shared && !tt_spawn_claim_exit(o->u.process.shared, code)) continue;   /* it ended first */
        if (o->u.process.pidfd >= 0) pidfd_kill(o->u.process.pidfd, SIGKILL);
    }
    if (j->has_self) tt_exit_process((int)code);
    return TRUE;
}

TT_EXPORTS("kernel32", spawn,
    TT_X(CreateProcessW), TT_X(CreateProcessA), TT_X(GetExitCodeProcess),
    TT_X(CreateJobObjectW), TT_X(CreateJobObjectA), TT_X(OpenJobObjectW), TT_X(AssignProcessToJobObject), TT_X(IsProcessInJob),
    TT_X(SetInformationJobObject), TT_X(QueryInformationJobObject), TT_X(TerminateJobObject))
