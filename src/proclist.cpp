/*
 * The processes of a prefix: every Titania process records its Windows image path, parent, command line
 * and PEB in <prefix runtime dir>/procs/<pid>-<pid namespace>-<start time> (tt_prefix_run_dir: private to
 * the user at every level) and removes the file when it exits. Toolhelp snapshots, QueryFullProcessImageName
 * / GetModuleFileNameEx / NtQueryInformationProcess on other processes and WMI's Win32_Process read it (Wine
 * keeps this in wineserver). The name is the process's identity, the one the handle broker and window tables
 * use (tt_pidns_id, tt_proc_start): no two processes share a name, also not after pid reuse (a sandboxed run
 * reuses the same small pids) or across pid namespaces sharing the prefix (review 110 R4), so an entry of a
 * dead process can be removed by name without ever hitting a live one (R5). Entries of other namespaces
 * are neither used nor removed: their pids are not ours to check.
 */
#include "titania.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <vector>

struct tt_procinfo { DWORD pid, ppid; std::string image, cmd; };
uint64_t tt_proc_start(pid_t pid);            /* hbroker.cpp */
bool tt_proc_alive(pid_t pid, uint64_t start);
uint64_t tt_pidns_id(void);
bool tt_other_runtime_candidates(char cand[4][PATH_MAX]);   /* process.cpp */

static char proc_path[512];
static pthread_once_t proc_once = PTHREAD_ONCE_INIT;
static void find_proc_dir(void)
{
    const char *base = tt_prefix_run_dir();
    if (*base && (size_t)snprintf(proc_path, sizeof proc_path, "%s/procs", base) < sizeof proc_path && !tt_private_dir(proc_path)) {
        tt_log("titania: %s is not a private directory of this user: no process list\n", proc_path);
        proc_path[0] = 0;
    }
}
static std::string proc_dir(void) { pthread_once(&proc_once, find_proc_dir); return proc_path; }
static std::string entry_name(DWORD pid, uint64_t ns, uint64_t start)
{
    char b[80]; snprintf(b, sizeof b, "%u-%llx-%llx", (unsigned)pid, (unsigned long long)ns, (unsigned long long)start);
    return b;
}
/* the entry of the process that has pid now ("" when there is none or no directory) */
static std::string entry_file(DWORD pid)
{
    std::string d = proc_dir();
    uint64_t start = pid ? tt_proc_start((pid_t)pid) : 0;
    return d.empty() || !start ? std::string() : d + "/" + entry_name(pid, tt_pidns_id(), start);
}

/* process start, once the main image is known */
void tt_proclist_register(void)
{
    if (!tt_main_module || !tt_main_module->win_path) return;
    std::string f = entry_file((DWORD)getpid());
    if (f.empty()) return;
    char *img = tt_w2u(tt_main_module->win_path, -1);
    typedef WCHAR *(WINAPI *gcl_t)(void);
    gcl_t gcl = (gcl_t)tt_builtin_lookup("kernel32", "GetCommandLineW");
    char *cmd = gcl ? tt_w2u(gcl(), -1) : nullptr;
    std::string data = "parent=" + std::to_string(tt_parent_pid()) + "\nimage=" + (img ? img : "") + "\ncmd=" + (cmd ? cmd : "") +
                       "\npeb=" + std::to_string((unsigned long long)(uintptr_t)tt_peb) + "\n";
    free(img); free(cmd);
    for (char &c : data) if (c == '\r') c = ' ';
    std::string tmp = f + ".tmp";
    unlink(tmp.c_str());   /* only ever ours: the name is this process's identity */
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    bool ok = write(fd, data.data(), data.size()) == (ssize_t)data.size();
    close(fd);
    if (!ok || rename(tmp.c_str(), f.c_str())) unlink(tmp.c_str());
}
/* CreateProcess, in the parent: the child is a process of the list from the moment it exists, as on Windows (bug,
 * topic 581: until it had loaded its image and registered itself, another process could neither list nor open it:
 * a launcher's service opening the game it was just told about). The child's own entry replaces this one (its
 * rename); this one never replaces the child's (link fails on an existing name). A child that never gets as far
 * leaves an entry of a dead process, which the next listing removes. */
void tt_proclist_register_child(pid_t pid, const char *unix_exe, const WCHAR *cmdline)
{
    std::string f = entry_file((DWORD)pid);
    if (f.empty()) return;
    char *img = tt_unix_to_win(unix_exe), *cmd = cmdline ? tt_w2u(cmdline, -1) : nullptr;
    std::string data = "parent=" + std::to_string(getpid()) + "\nimage=" + (img ? img : "") + "\ncmd=" + (cmd ? cmd : "") + "\npeb=0\n";
    free(img); free(cmd);
    for (char &c : data) if (c == '\r') c = ' ';
    std::string tmp = f + ".ptmp";   /* (the child's own is .tmp) */
    unlink(tmp.c_str());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    bool ok = write(fd, data.data(), data.size()) == (ssize_t)data.size();
    close(fd);
    if (ok && link(tmp.c_str(), f.c_str())) {}   /* EEXIST: the child was faster */
    unlink(tmp.c_str());
}
void tt_proclist_unregister(void)
{
    if (!tt_main_module) return;
    std::string f = entry_file((DWORD)getpid());
    if (!f.empty()) unlink(f.c_str());
}

struct entry { tt_procinfo pi; uint64_t peb; };
/* the entry of the process that has pid now, read through no symlink */
static bool read_live_entry(DWORD pid, entry &out)
{
    std::string file = entry_file(pid);
    if (file.empty()) return false;
    int fd = open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    FILE *f = fstat(fd, &st) || !S_ISREG(st.st_mode) ? nullptr : fdopen(fd, "r");
    if (!f) { close(fd); return false; }
    out = entry{ tt_procinfo{ pid, 0, "", "" }, 0 };
    char line[8192];
    while (fgets(line, sizeof line, f)) {
        std::string l = line; if (!l.empty() && l.back() == '\n') l.pop_back();
        if (!l.compare(0, 7, "parent=")) out.pi.ppid = (DWORD)strtoul(l.c_str() + 7, nullptr, 10);
        else if (!l.compare(0, 6, "image=")) out.pi.image = l.substr(6);
        else if (!l.compare(0, 4, "cmd=")) out.pi.cmd = l.substr(4);
        else if (!l.compare(0, 4, "peb=")) out.peb = strtoull(l.c_str() + 4, nullptr, 10);
    }
    fclose(f);
    return !out.pi.image.empty();
}
std::vector<tt_procinfo> tt_proclist(void)
{
    std::vector<tt_procinfo> r;
    std::string d = proc_dir();
    if (d.empty()) return r;
    DIR *dir = opendir(d.c_str());
    if (!dir) return r;
    uint64_t ns = tt_pidns_id();
    while (dirent *e = readdir(dir)) {
        char *p; unsigned long pid = strtoul(e->d_name, &p, 10);
        if (e->d_name[0] < '1' || e->d_name[0] > '9' || *p != '-') continue;
        uint64_t ens = strtoull(p + 1, &p, 16), start;
        if (*p != '-') continue;
        start = strtoull(p + 1, &p, 16);
        if (*p || ens != ns || pid > 0x7FFFFFFF) continue;   /* (a .tmp being written; another namespace's) */
        if (!tt_proc_alive((pid_t)pid, start)) {   /* a dead process's: its name is no other's */
            if (!strcmp(e->d_name, entry_name((DWORD)pid, ens, start).c_str())) unlinkat(dirfd(dir), e->d_name, 0);
            continue;
        }
        entry en;
        if (read_live_entry((DWORD)pid, en)) r.push_back(en.pi);
    }
    closedir(dir);
    return r;
}
/* the PEB address another process of the prefix recorded (NtQueryInformationProcess); 0 when unknown */
uint64_t tt_process_peb(DWORD pid)
{
    entry en;
    return read_live_entry(pid, en) ? en.peb : 0;
}
/* the immutable parent PID another Titania process of the prefix recorded; 0 when unknown */
uint32_t tt_proclist_ppid(DWORD pid)
{
    entry en;
    return read_live_entry(pid, en) ? (uint32_t)en.pi.ppid : 0;
}
bool tt_procinfo_of(DWORD pid, tt_procinfo &out)
{
    entry en;
    if (!read_live_entry(pid, en)) return false;
    out = en.pi;
    return true;
}
namespace {
struct rt_entry { dev_t dev; ino_t ino; char path[PATH_MAX]; };
rt_entry proclist_rt[8];
int proclist_n_rt;
pthread_once_t proclist_rt_once = PTHREAD_ONCE_INIT;

bool readlink_exe_stripped(const char *link, char out[PATH_MAX])
{
    ssize_t n = readlink(link, out, PATH_MAX - 1);
    if (n <= 0) return false;
    out[n] = '\0';
    static const char del[] = " (deleted)";
    if ((size_t)n > sizeof del - 1 && !strcmp(out + n - (sizeof del - 1), del))
        out[n - (sizeof del - 1)] = '\0';
    return true;
}
void proclist_rt_init(void)
{
    auto add = [](const char *p, bool is_link) {
        if (proclist_n_rt >= 8 || !p[0]) return;
        struct stat st;
        if (stat(p, &st) != 0) return;
        rt_entry &r = proclist_rt[proclist_n_rt++];
        r.dev = st.st_dev; r.ino = st.st_ino; r.path[0] = '\0';
        if (is_link) { if (!readlink_exe_stripped(p, r.path)) r.path[0] = '\0'; }
        else if (!realpath(p, r.path)) r.path[0] = '\0';
    };
    add("/proc/self/exe", true);
    static char cand[4][PATH_MAX], own[3][PATH_MAX];
    if (proclist_n_rt && proclist_rt[0].path[0]) {
        const char *sl = strrchr(proclist_rt[0].path, '/');
        int dl = sl ? (int)(sl - proclist_rt[0].path) : 0;
        snprintf(own[0], PATH_MAX, "%.*s/titania", dl, proclist_rt[0].path);
        snprintf(own[1], PATH_MAX, "%.*s/%s", dl, proclist_rt[0].path, TT_64 ? "wine64-preloader" : "wine-preloader");
        int pl = dl;
        while (pl > 0 && proclist_rt[0].path[pl - 1] != '/') pl--;
        snprintf(own[2], PATH_MAX, "%.*s%s", pl, proclist_rt[0].path, TT_64 ? "i386/wine-preloader" : "x86_64/wine64-preloader");
        for (char *o : { own[0], own[1], own[2] }) {
            if (!strcmp(o, proclist_rt[0].path) || proclist_n_rt >= 8) continue;
            rt_entry &r = proclist_rt[proclist_n_rt++];
            snprintf(r.path, PATH_MAX, "%s", o);
            r.dev = (dev_t)-1; r.ino = (ino_t)-1;
        }
    }
    if (tt_other_runtime_candidates(cand)) for (auto &c : cand) add(c, false);
}
} // namespace

/* the Windows-style path (Z:\...) of the executable of the host process that started this top-level process, or
 * NULL: never a Titania runtime binary (same-arch, cross-arch titania32/preloader, or unlinked/upgraded) */
static WCHAR *host_parent_image(DWORD pid)
{
    pthread_once(&proclist_rt_once, proclist_rt_init);
    if (!proclist_n_rt) return nullptr;
    char proc_exe[64], target[PATH_MAX];
    snprintf(proc_exe, sizeof proc_exe, "/proc/%u/exe", (unsigned)pid);
    struct stat tgt_st;
    if (stat(proc_exe, &tgt_st) != 0) return nullptr;
    for (int i = 0; i < proclist_n_rt; i++)
        if (proclist_rt[i].dev == tgt_st.st_dev && proclist_rt[i].ino == tgt_st.st_ino) return nullptr;
    if (!readlink_exe_stripped(proc_exe, target)) return nullptr;
    for (int i = 0; i < proclist_n_rt; i++)
        if (proclist_rt[i].path[0] && !strcmp(proclist_rt[i].path, target)) return nullptr;
    char *win = tt_unix_to_win(target);
    if (!win) return nullptr;
    WCHAR *w = tt_u2w(win, -1);
    free(win);
    return w;
}

DWORD tt_steam_presented_pid(DWORD only_if);   /* steam.cpp: the Linux Steam client a Steam game is shown as steam.exe */
static const char STEAM_EXE[] = "C:\\Program Files (x86)\\Steam\\steam.exe";

/* the Windows image path of a process (UTF-16, malloc'd), or NULL. Only processes a program can see have one
 * (tt_process_scope): no /proc/<pid>/exe of any other host process (topic 581, bug: every live host pid resolved) */
WCHAR *tt_process_image_path(DWORD pid)
{
    if (pid == (DWORD)getpid()) {
        if (!tt_main_module || !tt_main_module->win_path) return nullptr;
        size_t n = (tt_wcslen(tt_main_module->win_path) + 1) * 2;
        WCHAR *w = (WCHAR *)malloc(n); memcpy(w, tt_main_module->win_path, n);
        return w;
    }
    if (!pid) return nullptr;
    tt_procinfo pi;
    if (tt_procinfo_of(pid, pi)) return tt_u2w(pi.image.c_str(), -1);
    if (tt_steam_presented_pid(pid)) return tt_u2w(STEAM_EXE, -1);
    return pid == (DWORD)tt_parent_pid() ? host_parent_image(pid) : nullptr;
}

/* ------------------------------------------------------------------ the processes a program can see (topic 581)
 * One set for every API: this process, the prefix's other Titania processes (the entries above), and two host
 * processes Titania presents on purpose: the one that started a top-level process (tt_host_parent) and, to a Steam
 * game, the running Steam client as steam.exe (steam.cpp). Every enumeration lists exactly tt_visible_processes;
 * OpenProcess and every API taking a process id accept exactly tt_process_scope != TT_SCOPE_NONE. A pid of any
 * other host process does not exist for a program (Windows: ERROR_INVALID_PARAMETER / STATUS_INVALID_CID). */

/* the process that has pid now has a list entry (no symlink followed, nothing parsed) */
static bool has_entry(DWORD pid)
{
    std::string f = entry_file(pid);
    struct stat st;
    return !f.empty() && !lstat(f.c_str(), &st) && S_ISREG(st.st_mode);
}
/* The live non-Titania parent of this process (a shell, Steam's reaper): listed since 70ee5fe8 so that a walk up
 * th32ParentProcessID finds a process. It is the only host process shown, and it is protected: it lists, it
 * never opens (ERROR_ACCESS_DENIED). To stop presenting it, return false here: every user follows. */
bool tt_host_parent(tt_procinfo &out)
{
    DWORD ppid = (DWORD)tt_parent_pid();
    if (!ppid || ppid == (DWORD)getpid() || (int32_t)ppid < 0 || has_entry(ppid)) return false;   /* (a Titania parent has an entry) */
    char path[64], st[512], state = 0; int gppid = 0;
    snprintf(path, sizeof path, "/proc/%u/stat", (unsigned)ppid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd >= 0 ? read(fd, st, sizeof st - 1) : -1;
    if (fd >= 0) close(fd);
    if (n <= 0) return false;
    st[n] = 0;
    const char *rp = strrchr(st, ')');
    if (!rp || sscanf(rp + 1, " %c %d", &state, &gppid) < 1 || state == 'Z') return false;
    WCHAR *img = host_parent_image(ppid);
    if (!img) return false;
    char *u = tt_w2u(img, -1);
    out = tt_procinfo{ ppid, gppid > 0 ? (DWORD)gppid : 0, u ? u : "", "" };
    free(u); free(img);
    return !out.image.empty();
}
/* 0: no process of this world, 1: a Windows process (it opens), 2: listed but protected (the host parent). Cheap:
 * one /proc/<pid>/stat read and one lstat for another pid, nothing for our own */
int tt_process_scope(DWORD pid)
{
    if (!pid || (int32_t)pid < 0) return 0;
    if (pid == (DWORD)getpid()) return 1;
    DWORD child_il;   /* a child of ours is a process from CreateProcess on, before it has registered here */
    if (has_entry(pid) || tt_spawn_child_il((pid_t)pid, &child_il) || tt_steam_presented_pid(pid)) return 1;
    tt_procinfo hp;
    return pid == (DWORD)tt_parent_pid() && tt_host_parent(hp) ? 2 : 0;   /* (Steam as the parent: it opens, above) */
}
/* every process an enumeration reports: the prefix's (this one among them, also before it registered), then the
 * host parent */
std::vector<tt_procinfo> tt_visible_processes(void)
{
    std::vector<tt_procinfo> r = tt_proclist();
    DWORD self = (DWORD)getpid();
    bool have_self = false;
    for (const tt_procinfo &p : r) if (p.pid == self) have_self = true;
    if (!have_self) {
        char *img = tt_main_module && tt_main_module->win_path ? tt_w2u(tt_main_module->win_path, -1) : nullptr;
        r.push_back({ self, (DWORD)tt_parent_pid(), img ? img : "", "" });
        free(img);
    }
    bool listed = false;
    DWORD steam = tt_steam_presented_pid(0);
    for (const tt_procinfo &p : r) if (p.pid == steam) listed = true;
    if (steam && !listed) r.push_back({ steam, 0, STEAM_EXE, "" });
    tt_procinfo hp;
    if (tt_host_parent(hp) && hp.pid != steam) r.push_back(hp);
    return r;
}
std::vector<DWORD> tt_visible_pids(void)
{
    std::vector<DWORD> r;
    for (const tt_procinfo &p : tt_visible_processes()) r.push_back(p.pid);
    return r;
}
