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
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <vector>

struct tt_procinfo { DWORD pid, ppid; std::string image, cmd; };
uint64_t tt_proc_start(pid_t pid);            /* hbroker.cpp */
bool tt_proc_alive(pid_t pid, uint64_t start);
uint64_t tt_pidns_id(void);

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
/* the Windows image path of a process (UTF-16, malloc'd), or NULL */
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
    /* non-Titania live Linux process (e.g., Steam/reaper parent): fall back to /proc/<pid>/exe -> Z:\...;
     * never leak Titania's own host binary if a Titania process has no valid prefix proclist entry */
    char proc_exe[64], target[4096];
    snprintf(proc_exe, sizeof proc_exe, "/proc/%u/exe", (unsigned)pid);
    ssize_t n = readlink(proc_exe, target, sizeof target - 1);
    if (n <= 0) return nullptr;
    target[n] = '\0';
    if (n > 10 && !strcmp(target + n - 10, " (deleted)")) target[n - 10] = '\0';
    struct stat self_st, tgt_st;
    if (stat("/proc/self/exe", &self_st) == 0 && stat(target, &tgt_st) == 0 &&
        self_st.st_dev == tgt_st.st_dev && self_st.st_ino == tgt_st.st_ino)
        return nullptr;
    char *win = tt_unix_to_win(target);
    if (!win) return nullptr;
    WCHAR *w = tt_u2w(win, -1);
    free(win);
    return w;
}
