/*
 * The processes of a prefix: every Titania process records its Windows image path, parent and
 * command line in <runtime dir>/titania-<prefix hash>/procs/<pid> and removes the file when it
 * exits. Toolhelp snapshots, QueryFullProcessImageName / GetModuleFileNameEx on other processes
 * and WMI's Win32_Process read it (Wine keeps this in wineserver). Entries of processes that died
 * without cleaning up are skipped (and removed) by a liveness check.
 */
#include "titania.h"
#include <dirent.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <vector>

struct tt_procinfo { DWORD pid, ppid; std::string image, cmd; };

static std::string proc_dir(void)
{
    static char path[512];   /* computed once at registration, before other threads exist */
    if (!path[0]) {
        const char *rt = getenv("XDG_RUNTIME_DIR");
        uint64_t h = 1469598103934665603ull;
        for (const char *p = tt_prefix ? tt_prefix : ""; *p; p++) h = (h ^ (unsigned char)*p) * 1099511628211ull;
        snprintf(path, sizeof path, "%s/titania-%016llx", rt && *rt ? rt : "/tmp", (unsigned long long)h);
        mkdir(path, 0700);
        strncat(path, "/procs", sizeof path - strlen(path) - 1);
        mkdir(path, 0700);
    }
    return path;
}
static std::string my_file(void) { return proc_dir() + "/" + std::to_string(getpid()); }

/* process start, once the main image is known */
void tt_proclist_register(void)
{
    if (!tt_main_module || !tt_main_module->win_path) return;
    char *img = tt_w2u(tt_main_module->win_path, -1);
    typedef WCHAR *(WINAPI *gcl_t)(void);
    gcl_t gcl = (gcl_t)tt_builtin_lookup("kernel32", "GetCommandLineW");
    char *cmd = gcl ? tt_w2u(gcl(), -1) : nullptr;
    std::string data = "parent=" + std::to_string(getppid()) + "\nimage=" + (img ? img : "") + "\ncmd=" + (cmd ? cmd : "") +
                       "\npeb=" + std::to_string((unsigned long long)(uintptr_t)tt_peb) + "\n";
    free(img); free(cmd);
    for (char &c : data) if (c == '\r') c = ' ';
    std::string f = my_file(), tmp = f + ".tmp";
    if (FILE *o = fopen(tmp.c_str(), "w")) { fwrite(data.data(), 1, data.size(), o); fclose(o); rename(tmp.c_str(), f.c_str()); }
}
void tt_proclist_unregister(void) { if (tt_main_module) unlink(my_file().c_str()); }

static bool read_entry(const std::string &file, DWORD pid, tt_procinfo &out)
{
    FILE *f = fopen(file.c_str(), "r");
    if (!f) return false;
    out = tt_procinfo{ pid, 0, "", "" };
    char line[8192];
    while (fgets(line, sizeof line, f)) {
        std::string l = line; if (!l.empty() && l.back() == '\n') l.pop_back();
        if (!l.compare(0, 7, "parent=")) out.ppid = (DWORD)strtoul(l.c_str() + 7, nullptr, 10);
        else if (!l.compare(0, 6, "image=")) out.image = l.substr(6);
        else if (!l.compare(0, 4, "cmd=")) out.cmd = l.substr(4);
    }
    fclose(f);
    return !out.image.empty();
}
static bool live(DWORD pid)
{
    if (kill((pid_t)pid, 0) && errno != EPERM) return false;
    char p[64], exe[512]; snprintf(p, sizeof p, "/proc/%u/exe", pid);
    ssize_t n = readlink(p, exe, sizeof exe - 1);
    if (n <= 0) return true;   /* cannot tell: keep it */
    exe[n] = 0;
    /* a reused PID is not ours. Ours: a runtime path ("titania"), the runtime under a Wine preloader name (the EOS
     * bootstrapper and its game run as wine64-preloader), or this runtime's file under any name. Bug (review 117
     * M2): in a dev tree (.../Titania/build/wine64-preloader) both counted as dead, their records were removed and
     * the bootstrapper could not get its game's path */
    if (strstr(exe, "titania")) return true;
    size_t k = strlen("-preloader");
    if ((size_t)n > k && !strcmp(exe + n - k, "-preloader")) return true;
    struct stat a, b;
    return !stat(p, &a) && !stat("/proc/self/exe", &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
std::vector<tt_procinfo> tt_proclist(void)
{
    std::vector<tt_procinfo> r;
    std::string d = proc_dir();
    DIR *dir = opendir(d.c_str());
    if (!dir) return r;
    while (dirent *e = readdir(dir)) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9' || strchr(e->d_name, '.')) continue;
        DWORD pid = (DWORD)strtoul(e->d_name, nullptr, 10);
        tt_procinfo pi;
        if (!live(pid)) { unlink((d + "/" + e->d_name).c_str()); continue; }
        if (read_entry(d + "/" + e->d_name, pid, pi)) r.push_back(pi);
    }
    closedir(dir);
    return r;
}
/* the PEB address another process of the prefix recorded (NtQueryInformationProcess); 0 when unknown */
uint64_t tt_process_peb(DWORD pid)
{
    FILE *f = fopen((proc_dir() + "/" + std::to_string(pid)).c_str(), "r");
    if (!f) return 0;
    char line[8192]; uint64_t peb = 0;
    while (fgets(line, sizeof line, f)) if (!strncmp(line, "peb=", 4)) peb = strtoull(line + 4, nullptr, 10);
    fclose(f);
    return live(pid) ? peb : 0;
}
bool tt_procinfo_of(DWORD pid, tt_procinfo &out)
{
    if (!live(pid)) return false;
    return read_entry(proc_dir() + "/" + std::to_string(pid), pid, out);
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
    tt_procinfo pi;
    if (!tt_procinfo_of(pid, pi)) return nullptr;
    return tt_u2w(pi.image.c_str(), -1);
}
