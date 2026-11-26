/*
 * Process & thread runtime: TEB/PEB on the GS segment, thread creation, environment,
 * command line, UTF-16 conversion, Windows<->Unix path mapping, entry point.
 */
#include "hc.h"
#include <asm/prctl.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <linux/futex.h>
#include <unistd.h>
#include <stdarg.h>
#include <setjmp.h>
#include <dirent.h>
#include <strings.h>
#include <errno.h>
#include <time.h>
#include <pwd.h>
#include <sched.h>
#include <limits.h>
#include <ctype.h>
#include <signal.h>

uint8_t *hc_peb;
int hc_debug;
char *hc_prefix;
char *hc_cmdline_a;
WCHAR *hc_cmdline_w;
int hc_argc;
char **hc_argv;                 /* Windows-style argv (argv[0] = C:\... or Z:\... path) */
hc_thread *hc_threads;
pthread_mutex_t hc_threads_lock = PTHREAD_MUTEX_INITIALIZER;
extern char *hc_dll_path;

void hc_log(const char *fmt, ...)
{
    char buf[2048];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n >= (int)sizeof buf) n = sizeof buf - 1;
    char out[2100];
    int m = snprintf(out, sizeof out, "[halcyon:%d] %s", (int)syscall(SYS_gettid), buf);
    if (write(2, out, m) < 0) {}
}

int hc_futex_wait(uint32_t *addr, uint32_t val, const struct timespec *rel)
{
    return (int)syscall(SYS_futex, addr, FUTEX_WAIT_PRIVATE, val, rel, NULL, 0);
}
int hc_futex_wake(uint32_t *addr, int n) { return (int)syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, n, NULL, NULL, 0); }

uint64_t hc_monotonic_100ns(void)
{
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100;
}

/* ------------------------------------------------------------------ unicode */

size_t hc_wcslen(const WCHAR *w) { size_t n = 0; if (w) while (w[n]) n++; return n; }

int hc_utf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen)
{
    const unsigned char *p = (const unsigned char *)s, *e = p + (slen < 0 ? strlen(s) + 1 : (size_t)slen);
    int n = 0;
    while (p < e) {
        uint32_t c = *p++;
        if (c >= 0xC0 && c < 0xE0 && p < e) c = ((c & 0x1F) << 6) | (*p++ & 0x3F);
        else if (c >= 0xE0 && c < 0xF0 && p + 1 < e) { c = ((c & 0x0F) << 12) | ((p[0] & 0x3F) << 6) | (p[1] & 0x3F); p += 2; }
        else if (c >= 0xF0 && p + 2 < e) { c = ((c & 0x07) << 18) | ((p[0] & 0x3F) << 12) | ((p[1] & 0x3F) << 6) | (p[2] & 0x3F); p += 3; }
        else if (c >= 0x80) c = 0xFFFD;
        if (c >= 0x10000) {
            if (out) { if (n + 2 > outlen) return -1; out[n] = 0xD800 + ((c - 0x10000) >> 10); out[n + 1] = 0xDC00 + ((c - 0x10000) & 0x3FF); }
            n += 2;
        } else {
            if (out) { if (n + 1 > outlen) return -1; out[n] = (WCHAR)c; }
            n++;
        }
    }
    return n;
}

int hc_utf16_to_utf8(const WCHAR *w, int wlen, char *out, int outlen)
{
    size_t len = wlen < 0 ? hc_wcslen(w) + 1 : (size_t)wlen;
    int n = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t c = w[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < len && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00); i++;
        }
        char b[4]; int k;
        if (c < 0x80) { b[0] = (char)c; k = 1; }
        else if (c < 0x800) { b[0] = 0xC0 | (c >> 6); b[1] = 0x80 | (c & 0x3F); k = 2; }
        else if (c < 0x10000) { b[0] = 0xE0 | (c >> 12); b[1] = 0x80 | ((c >> 6) & 0x3F); b[2] = 0x80 | (c & 0x3F); k = 3; }
        else { b[0] = 0xF0 | (c >> 18); b[1] = 0x80 | ((c >> 12) & 0x3F); b[2] = 0x80 | ((c >> 6) & 0x3F); b[3] = 0x80 | (c & 0x3F); k = 4; }
        if (out) { if (n + k > outlen) return -1; memcpy(out + n, b, k); }
        n += k;
    }
    return n;
}

char *hc_w2u(const WCHAR *w, int len)
{
    if (!w) return NULL;
    int wl = len < 0 ? (int)hc_wcslen(w) : len;
    int n = hc_utf16_to_utf8(w, wl, NULL, 0);
    char *s = malloc(n + 1);
    hc_utf16_to_utf8(w, wl, s, n);
    s[n] = 0;
    return s;
}

WCHAR *hc_u2w(const char *s, int len)
{
    if (!s) return NULL;
    int sl = len < 0 ? (int)strlen(s) : len;
    int n = hc_utf8_to_utf16(s, sl, NULL, 0);
    WCHAR *w = malloc((n + 1) * 2);
    hc_utf8_to_utf16(s, sl, w, n);
    w[n] = 0;
    return w;
}

/* ------------------------------------------------------------------ paths */

DWORD hc_errno_to_win(int e)
{
    switch (e) {
    case 0: return 0;
    case ENOENT: return ERROR_FILE_NOT_FOUND;
    case ENOTDIR: return ERROR_PATH_NOT_FOUND;
    case EACCES: case EPERM: case EROFS: return ERROR_ACCESS_DENIED;
    case EEXIST: return ERROR_ALREADY_EXISTS;
    case EBADF: return ERROR_INVALID_HANDLE;
    case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
    case ENOTEMPTY: return ERROR_DIR_NOT_EMPTY;
    case ENOSPC: return 112;  /* ERROR_DISK_FULL */
    case EISDIR: return ERROR_ACCESS_DENIED;
    case EINVAL: return ERROR_INVALID_PARAMETER;
    case EBUSY: return 32;    /* ERROR_SHARING_VIOLATION */
    default: return 31;       /* ERROR_GEN_FAILURE */
    }
}

/* Resolve a unix path case-insensitively, component by component. Only does directory
 * scans when the exact-case lookup fails (fast path = one lstat). Casefolded file systems
 * (ext4/f2fs +F) make the slow path unnecessary. */
static char *resolve_ci(const char *path)
{
    struct stat st;
    if (lstat(path, &st) == 0) return strdup(path);
    char *out = malloc(strlen(path) + 2);
    size_t ol = 0;
    const char *p = path;
    if (*p == '/') { out[ol++] = '/'; p++; }
    out[ol] = 0;
    while (*p) {
        const char *e = strchr(p, '/');
        size_t cl = e ? (size_t)(e - p) : strlen(p);
        char comp[NAME_MAX + 1];
        if (cl > NAME_MAX) cl = NAME_MAX;
        memcpy(comp, p, cl); comp[cl] = 0;
        char *cand = malloc(ol + cl + 2);
        memcpy(cand, out, ol); memcpy(cand + ol, comp, cl + 1);
        if (lstat(cand, &st) != 0) {
            DIR *d = opendir(ol ? out : ".");
            if (d) {
                struct dirent *de;
                while ((de = readdir(d))) if (!strcasecmp(de->d_name, comp)) { snprintf(comp, sizeof comp, "%s", de->d_name); break; }
                closedir(d);
            }
        }
        free(cand);
        memcpy(out + ol, comp, strlen(comp) + 1); ol += strlen(comp);
        p += cl;
        if (*p == '/') { out[ol++] = '/'; out[ol] = 0; while (*p == '/') p++; }
    }
    return out;
}

char *hc_win_to_unix(const char *win)
{
    if (!win) return NULL;
    char *tmp = strdup(win);
    for (char *c = tmp; *c; c++) if (*c == '\\') *c = '/';
    char *s = tmp;
    if (!strncmp(s, "//?/", 4) || !strncmp(s, "//./", 4)) s += 4;
    char *res;
    if (s[0] && s[1] == ':') {
        char drive = (char)tolower((unsigned char)s[0]);
        const char *rest = s + 2;
        while (*rest == '/') rest++;
        if (drive == 'z') { res = malloc(strlen(rest) + 2); sprintf(res, "/%s", rest); }
        else {
            char link[64]; snprintf(link, sizeof link, "dosdevices/%c:", drive);
            char base[4096];
            if (drive == 'c') snprintf(base, sizeof base, "%s/drive_c", hc_prefix);
            else snprintf(base, sizeof base, "%s/%s", hc_prefix, link);
            res = malloc(strlen(base) + strlen(rest) + 2);
            sprintf(res, "%s/%s", base, rest);
        }
    } else if (s[0] == '/' && strncmp(s, hc_prefix, strlen(hc_prefix)) && access(s, F_OK) != 0 &&
               s[1] != 0 && strncmp(s, "/tmp", 4) && strncmp(s, "/home", 5) && strncmp(s, "/usr", 4)) {
        /* "\foo" = root of the current drive (C:) */
        res = malloc(strlen(hc_prefix) + strlen(s) + 16);
        sprintf(res, "%s/drive_c%s", hc_prefix, s);
    } else res = strdup(s);
    free(tmp);
    size_t l = strlen(res);
    while (l > 1 && res[l - 1] == '/') res[--l] = 0;
    char *r = resolve_ci(res);
    free(res);
    return r;
}

char *hc_unix_to_win(const char *up)
{
    char abs[PATH_MAX];
    if (up[0] != '/') { if (!getcwd(abs, sizeof abs)) abs[0] = 0; strncat(abs, "/", sizeof abs - strlen(abs) - 1); strncat(abs, up, sizeof abs - strlen(abs) - 1); }
    else snprintf(abs, sizeof abs, "%s", up);
    char dc[PATH_MAX]; snprintf(dc, sizeof dc, "%s/drive_c", hc_prefix);
    size_t dl = strlen(dc);
    char *out = malloc(strlen(abs) + 4);
    if (!strncmp(abs, dc, dl) && (abs[dl] == '/' || abs[dl] == 0)) sprintf(out, "C:%s", abs[dl] ? abs + dl : "/");
    else sprintf(out, "Z:%s", abs);
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
    return out;
}

static void mkdirs(const char *path)
{
    char tmp[PATH_MAX]; snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(tmp, 0755); *p = '/'; }
    mkdir(tmp, 0755);
}

static const char *user_name(void)
{
    const char *u = getenv("USER");
    if (!u) { struct passwd *pw = getpwuid(getuid()); u = pw ? pw->pw_name : "user"; }
    return u;
}

static void prefix_init(void)
{
    const char *p = getenv("HALCYON_PREFIX");
    char buf[PATH_MAX];
    if (!p) { const char *h = getenv("HOME"); snprintf(buf, sizeof buf, "%s/.local/share/halcyon/default", h ? h : "/tmp"); p = buf; }
    mkdirs(p);
    hc_prefix = realpath(p, NULL);
    const char *dirs[] = { "drive_c/windows/system32", "drive_c/windows/temp", "drive_c/ProgramData",
                           "drive_c/Program Files", "drive_c/Program Files (x86)", "dosdevices", NULL };
    for (int i = 0; dirs[i]; i++) { snprintf(buf, sizeof buf, "%s/%s", hc_prefix, dirs[i]); mkdirs(buf); }
    const char *ud[] = { "AppData/Roaming", "AppData/Local/Temp", "Documents", "Saved Games", NULL };
    for (int i = 0; ud[i]; i++) { snprintf(buf, sizeof buf, "%s/drive_c/users/%s/%s", hc_prefix, user_name(), ud[i]); mkdirs(buf); }
}

/* ------------------------------------------------------------------ environment */

pthread_mutex_t hc_env_lock = PTHREAD_MUTEX_INITIALIZER;
char **hc_env;      /* UTF-8 "NAME=value" */
int hc_env_n;

static int env_find(const char *name, size_t nl)
{
    for (int i = 0; i < hc_env_n; i++)
        if (!strncasecmp(hc_env[i], name, nl) && hc_env[i][nl] == '=') return i;
    return -1;
}

void hc_env_set(const char *name, const char *value)
{
    pthread_mutex_lock(&hc_env_lock);
    size_t nl = strlen(name);
    int i = env_find(name, nl);
    if (!value) {
        if (i >= 0) { free(hc_env[i]); hc_env[i] = hc_env[--hc_env_n]; }
    } else {
        char *e = malloc(nl + strlen(value) + 2);
        sprintf(e, "%s=%s", name, value);
        if (i >= 0) { free(hc_env[i]); hc_env[i] = e; }
        else { hc_env = realloc(hc_env, sizeof(char *) * (hc_env_n + 2)); hc_env[hc_env_n++] = e; hc_env[hc_env_n] = NULL; }
    }
    pthread_mutex_unlock(&hc_env_lock);
}

/* returns malloc'd copy or NULL */
char *hc_env_get(const char *name)
{
    pthread_mutex_lock(&hc_env_lock);
    int i = env_find(name, strlen(name));
    char *r = i >= 0 ? strdup(hc_env[i] + strlen(name) + 1) : NULL;
    pthread_mutex_unlock(&hc_env_lock);
    return r;
}

static void append_arg(char **cl, size_t *len, const char *a)
{
    bool quote = !*a || strpbrk(a, " \t\"");
    size_t need = *len + strlen(a) * 2 + 4;
    *cl = realloc(*cl, need);
    char *o = *cl + *len;
    if (*len) *o++ = ' ';
    if (quote) *o++ = '"';
    for (const char *p = a; *p; p++) { if (*p == '"') *o++ = '\\'; *o++ = *p; }
    if (quote) *o++ = '"';
    *o = 0;
    *len = o - *cl;
}

void hc_init_environment(int argc, char **argv, const char *exe_unix)
{
    prefix_init();
    hc_dll_path = getenv("HALCYON_DLL_PATH");
    extern char **environ;
    for (char **e = environ; *e; e++) {
        if (!strncmp(*e, "PATH=", 5) || !strncmp(*e, "TEMP=", 5) || !strncmp(*e, "TMP=", 4)) continue;
        char *eq = strchr(*e, '=');
        if (!eq) continue;
        char name[256]; snprintf(name, sizeof name, "%.*s", (int)(eq - *e), *e);
        hc_env_set(name, eq + 1);
    }
    char buf[PATH_MAX];
    const char *u = user_name();
    hc_env_set("SystemRoot", "C:\\windows"); hc_env_set("windir", "C:\\windows"); hc_env_set("SystemDrive", "C:");
    hc_env_set("PATH", "C:\\windows\\system32;C:\\windows");
    hc_env_set("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    hc_env_set("OS", "Windows_NT");
    hc_env_set("PROCESSOR_ARCHITECTURE", "AMD64");
    snprintf(buf, sizeof buf, "%d", get_nprocs()); hc_env_set("NUMBER_OF_PROCESSORS", buf);
    hc_env_set("ProgramFiles", "C:\\Program Files"); hc_env_set("ProgramFiles(x86)", "C:\\Program Files (x86)");
    hc_env_set("ProgramData", "C:\\ProgramData"); hc_env_set("ALLUSERSPROFILE", "C:\\ProgramData");
    hc_env_set("USERNAME", u); hc_env_set("COMPUTERNAME", "HALCYON");
    snprintf(buf, sizeof buf, "C:\\users\\%s", u); hc_env_set("USERPROFILE", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Roaming", u); hc_env_set("APPDATA", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Local", u); hc_env_set("LOCALAPPDATA", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Local\\Temp", u); hc_env_set("TEMP", buf); hc_env_set("TMP", buf);

    hc_argc = argc;
    hc_argv = calloc(argc + 1, sizeof(char *));
    hc_argv[0] = hc_unix_to_win(exe_unix);
    for (int i = 1; i < argc; i++) hc_argv[i] = strdup(argv[i]);
    size_t len = 0;
    for (int i = 0; i < argc; i++) append_arg(&hc_cmdline_a, &len, hc_argv[i]);
    if (!hc_cmdline_a) hc_cmdline_a = strdup("");
    hc_cmdline_w = hc_u2w(hc_cmdline_a, -1);
}

/* ------------------------------------------------------------------ TEB / PEB */

static void set_gs(void *teb)
{
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, teb) != 0) { perror("arch_prctl(ARCH_SET_GS)"); abort(); }
}

static void peb_init(void)
{
    hc_peb = mmap(NULL, PEB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    *(ULONG *)(hc_peb + PEB_OSMajorVersion) = 10;
    *(ULONG *)(hc_peb + PEB_OSMinorVersion) = 0;
    *(USHORT *)(hc_peb + PEB_OSBuildNumber) = 19045;
    *(ULONG *)(hc_peb + PEB_OSPlatformId) = 2;
    *(ULONG *)(hc_peb + PEB_NumberOfProcessors) = (ULONG)get_nprocs();
    *(HANDLE *)(hc_peb + PEB_ProcessHeap) = (HANDLE)0x10000;   /* see heap code */
    RTL_USER_PROCESS_PARAMETERS *pp = calloc(1, sizeof *pp + 64);
    pp->MaximumLength = pp->Length = sizeof *pp;
    *(RTL_USER_PROCESS_PARAMETERS **)(hc_peb + PEB_ProcessParameters) = pp;
}

static void process_params_fill(void)
{
    RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS **)(hc_peb + PEB_ProcessParameters);
    pp->CommandLine.Buffer = hc_cmdline_w;
    pp->CommandLine.Length = (USHORT)(hc_wcslen(hc_cmdline_w) * 2);
    pp->CommandLine.MaximumLength = pp->CommandLine.Length + 2;
    WCHAR *ip = hc_u2w(hc_argv[0], -1);
    pp->ImagePathName.Buffer = ip;
    pp->ImagePathName.Length = (USHORT)(hc_wcslen(ip) * 2);
    pp->ImagePathName.MaximumLength = pp->ImagePathName.Length + 2;
    pp->StdInput = hc_std_handle(0); pp->StdOutput = hc_std_handle(1); pp->StdError = hc_std_handle(2);
}

void hc_thread_list_add(hc_thread *t)
{
    pthread_mutex_lock(&hc_threads_lock);
    t->next = hc_threads; hc_threads = t;
    pthread_mutex_unlock(&hc_threads_lock);
}

static void thread_list_remove(hc_thread *t)
{
    pthread_mutex_lock(&hc_threads_lock);
    for (hc_thread **pp = &hc_threads; *pp; pp = &(*pp)->next) if (*pp == t) { *pp = t->next; break; }
    pthread_mutex_unlock(&hc_threads_lock);
}

static hc_thread *thread_alloc(void)
{
    hc_thread *t = calloc(1, sizeof *t);
    t->teb = mmap(NULL, TEB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    *(void **)(t->teb + TEB_Self) = t->teb;
    *(void **)(t->teb + TEB_Peb) = hc_peb;
    *(void **)(t->teb + TEB_ExceptionList) = (void *)-1;
    *(void **)(t->teb + TEB_TlsExpansionSlots) = calloc(TLS_EXPANSION_SLOTS, sizeof(void *));
    *(hc_thread **)(t->teb + 0x1FF8) = t;
    t->exit_code = STILL_ACTIVE;
    return t;
}

/* bind the calling host thread to t: GS, ids, stack bounds */
static void thread_bind(hc_thread *t)
{
    set_gs(t->teb);
    /* signal alt stack: fault handlers build the SEH frame on the thread's own stack */
    stack_t ss = { .ss_sp = mmap(NULL, 1 << 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), .ss_size = 1 << 16, .ss_flags = 0 };
    sigaltstack(&ss, NULL);
    t->tid = (pid_t)syscall(SYS_gettid);
    t->pthread = pthread_self();
    *(ULONG_PTR *)(t->teb + TEB_ClientId) = (ULONG_PTR)getpid();
    *(ULONG_PTR *)(t->teb + TEB_ClientId + 8) = (ULONG_PTR)t->tid;
    pthread_attr_t a;
    if (pthread_getattr_np(pthread_self(), &a) == 0) {
        void *lo; size_t sz;
        pthread_attr_getstack(&a, &lo, &sz);
        pthread_attr_destroy(&a);
        t->stack_limit = (uint8_t *)lo + 0x10000;   /* stay above the guard area */
        t->stack_base = (uint8_t *)lo + sz;
        *(void **)(t->teb + TEB_StackBase) = t->stack_base;
        *(void **)(t->teb + TEB_StackLimit) = t->stack_limit;
        *(void **)(t->teb + TEB_DeallocationStack) = lo;
    }
}

hc_thread *hc_thread_setup(void *sb, void *sl)
{
    (void)sb; (void)sl;
    hc_thread *t = thread_alloc();
    thread_bind(t);
    hc_thread_list_add(t);
    hc_tls_alloc_for_thread(t);
    return t;
}

/* Foreign host threads (driver/audio threads) that call into PE code get a TEB on demand. */
hc_thread *hc_ensure_thread(void)
{
    unsigned long gs = 0;
    syscall(SYS_arch_prctl, ARCH_GET_GS, &gs);
    if (gs) return hc_current();
    hc_thread *t = hc_thread_setup(NULL, NULL);
    extern hc_object *hc_thread_object_new(hc_thread *t);
    t->handle_obj = hc_thread_object_new(t);
    return t;
}

/* ------------------------------------------------------------------ CreateThread */

typedef struct hc_fls_cb { void (WINAPI *cb)(void *); } hc_fls_cb;
extern void hc_fls_thread_exit(hc_thread *t);

static void *thread_trampoline(void *p)
{
    hc_thread *t = p;
    thread_bind(t);
    while (__atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE) == 0) hc_futex_wait(&t->resume_futex, 0, NULL);
    hc_tls_alloc_for_thread(t);
    hc_thread_attach_all(t, 2 /* DLL_THREAD_ATTACH */);
    sigjmp_buf jb;
    t->exit_jmp = &jb;
    DWORD code;
    if (!sigsetjmp(jb, 0)) code = t->start(t->arg);
    else code = t->exit_code;
    t->exit_code = code;
    hc_fls_thread_exit(t);
    hc_thread_attach_all(t, 3 /* DLL_THREAD_DETACH */);
    thread_list_remove(t);
    hc_thread_finished(t);
    return NULL;
}

extern hc_object *hc_thread_object_new(hc_thread *t);

static WINAPI HANDLE hc_CreateThread(void *sa, SIZE_T stack, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid)
{
    (void)sa;
    hc_thread *t = thread_alloc();
    t->start = start; t->arg = arg;
    t->suspended = (flags & 4) != 0;   /* CREATE_SUSPENDED */
    t->resume_futex = t->suspended ? 0 : 1;
    hc_object *o = hc_thread_object_new(t);
    t->handle_obj = o;
    HANDLE h = hc_handle_alloc(o);          /* handle holds a reference */
    hc_thread_list_add(t);
    pthread_attr_t a; pthread_attr_init(&a);
    /* Host code (Vulkan drivers, shader compilers) runs on these stacks too: be generous. */
    size_t ss = stack > (8u << 20) ? stack : (8u << 20);
    pthread_attr_setstacksize(&a, ss);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    int r = pthread_create(&t->pthread, &a, thread_trampoline, t);
    pthread_attr_destroy(&a);
    if (r) { hc_set_last_error(ERROR_NOT_ENOUGH_MEMORY); hc_handle_close(h); return NULL; }
    if (tid) {  /* tid is only known once the thread runs; spin briefly */
        while (!__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE)) sched_yield();
        *tid = (DWORD)t->tid;
    }
    return h;
}

static WINAPI DWORD hc_ResumeThread(HANDLE h)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_THREAD);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return (DWORD)-1; }
    hc_thread *t = o->u.thread.t;
    DWORD prev = t->suspended ? 1 : 0;
    if (t->suspended) { t->suspended = 0; __atomic_store_n(&t->resume_futex, 1, __ATOMIC_RELEASE); hc_futex_wake(&t->resume_futex, 1); }
    hc_object_release(o);
    return prev;
}
static WINAPI DWORD hc_SuspendThread(HANDLE h) { (void)h; HC_FIXME("SuspendThread not supported\n"); return 0; }

static WINAPI void __attribute__((noreturn)) hc_ExitThread(DWORD code)
{
    hc_thread *t = hc_current();
    t->exit_code = code;
    if (t->exit_jmp) siglongjmp(*(sigjmp_buf *)t->exit_jmp, 1);
    hc_exit_process((int)code);   /* main thread */
}

static WINAPI BOOL hc_GetExitCodeThread(HANDLE h, DWORD *code)
{
    if (h == (HANDLE)(LONG_PTR)-2) { *code = STILL_ACTIVE; return TRUE; }
    hc_object *o = hc_handle_get(h, HC_OBJ_THREAD);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *code = o->u.thread.t->finished ? o->u.thread.t->exit_code : STILL_ACTIVE;
    hc_object_release(o);
    return TRUE;
}

static WINAPI DWORD hc_GetThreadId(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-2) return (DWORD)hc_current()->tid;
    hc_object *o = hc_handle_get(h, HC_OBJ_THREAD);
    if (!o) return 0;
    DWORD id = (DWORD)o->u.thread.t->tid;
    hc_object_release(o);
    return id;
}
static WINAPI DWORD hc_GetCurrentThreadId(void) { return (DWORD)*(ULONG_PTR *)(hc_teb() + TEB_ClientId + 8); }
static WINAPI DWORD hc_GetCurrentProcessId(void) { return (DWORD)getpid(); }
static WINAPI HANDLE hc_GetCurrentThread(void) { return (HANDLE)(LONG_PTR)-2; }
static WINAPI HANDLE hc_GetCurrentProcess(void) { return (HANDLE)(LONG_PTR)-1; }
static WINAPI void *hc_NtCurrentTeb(void) { return hc_teb(); }
static WINAPI DWORD hc_GetProcessId(HANDLE h) { return h == (HANDLE)(LONG_PTR)-1 ? (DWORD)getpid() : 0; }
static WINAPI BOOL hc_SetThreadPriority(HANDLE h, int p) { (void)h; (void)p; return TRUE; }
static WINAPI int hc_GetThreadPriority(HANDLE h) { (void)h; return 0; }
static WINAPI BOOL hc_SetThreadPriorityBoost(HANDLE h, BOOL b) { (void)h; (void)b; return TRUE; }
static WINAPI BOOL hc_SetPriorityClass(HANDLE h, DWORD c) { (void)h; (void)c; return TRUE; }
static WINAPI DWORD hc_GetPriorityClass(HANDLE h) { (void)h; return 0x20; }
static WINAPI DWORD_PTR hc_SetThreadAffinityMask(HANDLE h, DWORD_PTR m) { (void)h; (void)m; return 1; }
static WINAPI BOOL hc_GetProcessAffinityMask(HANDLE h, DWORD_PTR *pm, DWORD_PTR *sm)
{
    (void)h; int n = get_nprocs(); DWORD_PTR m = n >= 64 ? ~0ull : ((1ull << n) - 1);
    if (pm) *pm = m; if (sm) *sm = m; return TRUE;
}
static WINAPI BOOL hc_SwitchToThread(void) { sched_yield(); return TRUE; }
static WINAPI DWORD hc_GetCurrentProcessorNumber(void) { int c = sched_getcpu(); return c < 0 ? 0 : (DWORD)c; }
static WINAPI LONG hc_SetThreadDescription(HANDLE h, LPCWSTR d)
{
    if (h == (HANDLE)(LONG_PTR)-2) { char *s = hc_w2u(d, -1); s[strlen(s) > 15 ? 15 : strlen(s)] = 0; pthread_setname_np(pthread_self(), s); free(s); }
    return 0;
}
static WINAPI BOOL hc_IsWow64Process(HANDLE h, BOOL *w) { (void)h; *w = FALSE; return TRUE; }

void hc_exit_process(int code)
{
    fflush(stdout); fflush(stderr);
    extern void hc_crt_flush_all(void);
    hc_crt_flush_all();
    _exit(code);
}
static WINAPI void hc_ExitProcess(UINT code) { HC_TRACE("ExitProcess(%u)\n", code); hc_exit_process((int)code); }
static WINAPI BOOL hc_TerminateProcess(HANDLE h, UINT code)
{
    if (h == (HANDLE)(LONG_PTR)-1) hc_exit_process((int)code);
    HC_FIXME("TerminateProcess on other processes\n"); return FALSE;
}
static WINAPI BOOL hc_TerminateThread(HANDLE h, DWORD code) { (void)h; (void)code; HC_FIXME("TerminateThread unsupported\n"); return FALSE; }

/* ------------------------------------------------------------------ environment APIs */

static WINAPI DWORD hc_GetEnvironmentVariableA(LPCSTR name, LPSTR buf, DWORD size)
{
    char *v = hc_env_get(name);
    if (!v) { hc_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    DWORD n = (DWORD)strlen(v);
    if (n + 1 > size) { free(v); return n + 1; }
    memcpy(buf, v, n + 1); free(v);
    return n;
}
static WINAPI DWORD hc_GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD size)
{
    char *n8 = hc_w2u(name, -1), *v = hc_env_get(n8); free(n8);
    if (!v) { hc_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    WCHAR *w = hc_u2w(v, -1); free(v);
    DWORD n = (DWORD)hc_wcslen(w);
    if (n + 1 > size) { free(w); return n + 1; }
    memcpy(buf, w, (n + 1) * 2); free(w);
    return n;
}
static WINAPI BOOL hc_SetEnvironmentVariableA(LPCSTR n, LPCSTR v) { hc_env_set(n, v); return TRUE; }
static WINAPI BOOL hc_SetEnvironmentVariableW(LPCWSTR n, LPCWSTR v) { char *a = hc_w2u(n, -1), *b = hc_w2u(v, -1); hc_env_set(a, b); free(a); free(b); return TRUE; }
static WINAPI LPSTR hc_GetEnvironmentStringsA(void)
{
    pthread_mutex_lock(&hc_env_lock);
    size_t len = 1; for (int i = 0; i < hc_env_n; i++) len += strlen(hc_env[i]) + 1;
    char *b = malloc(len), *p = b;
    for (int i = 0; i < hc_env_n; i++) { size_t l = strlen(hc_env[i]) + 1; memcpy(p, hc_env[i], l); p += l; }
    *p = 0;
    pthread_mutex_unlock(&hc_env_lock);
    return b;
}
static WINAPI LPWSTR hc_GetEnvironmentStringsW(void)
{
    char *a = hc_GetEnvironmentStringsA();
    size_t len = 0; while (a[len] || a[len + 1]) len++;
    len += 2;
    int n = hc_utf8_to_utf16(a, (int)len, NULL, 0);
    WCHAR *w = malloc((n + 1) * 2);
    hc_utf8_to_utf16(a, (int)len, w, n);
    free(a);
    return w;
}
static WINAPI BOOL hc_FreeEnvironmentStringsA(LPSTR p) { free(p); return TRUE; }
static WINAPI BOOL hc_FreeEnvironmentStringsW(LPWSTR p) { free(p); return TRUE; }
static WINAPI DWORD hc_ExpandEnvironmentStringsA(LPCSTR src, LPSTR dst, DWORD size)
{
    char out[32768]; size_t o = 0;
    for (const char *p = src; *p && o < sizeof out - 1; ) {
        const char *e;
        if (*p == '%' && (e = strchr(p + 1, '%'))) {
            char name[256]; snprintf(name, sizeof name, "%.*s", (int)(e - p - 1), p + 1);
            char *v = hc_env_get(name);
            if (v) { size_t l = strlen(v); if (o + l < sizeof out) { memcpy(out + o, v, l); o += l; } free(v); p = e + 1; continue; }
        }
        out[o++] = *p++;
    }
    out[o] = 0;
    if (o + 1 <= size && dst) memcpy(dst, out, o + 1);
    return (DWORD)o + 1;
}
static WINAPI DWORD hc_ExpandEnvironmentStringsW(LPCWSTR src, LPWSTR dst, DWORD size)
{
    char *s = hc_w2u(src, -1); char out[32768];
    hc_ExpandEnvironmentStringsA(s, out, sizeof out); free(s);
    WCHAR *w = hc_u2w(out, -1); DWORD n = (DWORD)hc_wcslen(w) + 1;
    if (n <= size && dst) memcpy(dst, w, n * 2);
    free(w);
    return n;
}
static WINAPI LPSTR hc_GetCommandLineA(void) { return hc_cmdline_a; }
static WINAPI LPWSTR hc_GetCommandLineW(void) { return hc_cmdline_w; }

typedef struct { DWORD cb; LPSTR lpReserved, lpDesktop, lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError; } STARTUPINFOA;
static WINAPI void hc_GetStartupInfoA(STARTUPINFOA *si)
{
    memset(si, 0, sizeof *si); si->cb = sizeof *si; si->wShowWindow = 1;
    si->hStdInput = hc_std_handle(0); si->hStdOutput = hc_std_handle(1); si->hStdError = hc_std_handle(2);
}
static WINAPI void hc_GetStartupInfoW(STARTUPINFOA *si) { hc_GetStartupInfoA(si); }

/* ------------------------------------------------------------------ entry point */

static const char *exe_path;
static int exit_status;

static void *win_main_thread(void *p)
{
    (void)p;
    hc_thread *t = hc_thread_setup(NULL, NULL);
    t->handle_obj = hc_thread_object_new(t);
    t->resume_futex = 1;
    hc_seh_init();
    process_params_fill();
    hc_module *m = hc_load_exe(exe_path);
    if (!m) { hc_log("failed to load %s\n", exe_path); exit_status = 1; return NULL; }
    hc_process_attach_all();
    HC_TRACE("calling entry point %p\n", m->entry);
    int (WINAPI *entry)(void *) = m->entry;
    int code = entry(hc_peb);
    hc_exit_process(code);
}

int main(int argc, char **argv)
{
    int ai = 1;
    while (ai < argc && argv[ai][0] == '-') {
        if (!strcmp(argv[ai], "--debug") || !strcmp(argv[ai], "-d")) hc_debug = 1;
        else if (!strcmp(argv[ai], "--version")) { printf("halcyon 0.1.0 (x86-64, Wayland-only)\n"); return 0; }
        else if (!strcmp(argv[ai], "--")) { ai++; break; }
        else break;
        ai++;
    }
    if (getenv("HALCYON_DEBUG")) hc_debug = atoi(getenv("HALCYON_DEBUG"));
    if (ai >= argc) {
        fprintf(stderr, "usage: halcyon [--debug] program.exe [args...]\n"
                        "env: HALCYON_PREFIX, HALCYON_DLL_PATH (dirs with native DLLs, e.g. DXVK), HALCYON_DEBUG, HALCYON_STRICT\n");
        return 2;
    }
    exe_path = argv[ai];
    if (access(exe_path, R_OK) != 0) { fprintf(stderr, "halcyon: cannot read %s\n", exe_path); return 2; }
    peb_init();
    hc_init_environment(argc - ai, argv + ai, exe_path);
    pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, 16u << 20);
    pthread_t th;
    pthread_create(&th, &a, win_main_thread, NULL);
    pthread_join(th, NULL);
    return exit_status;
}

HC_EXPORTS("kernel32", process,
    HC_X(CreateThread), HC_X(ResumeThread), HC_X(SuspendThread), HC_X(ExitThread), HC_X(GetExitCodeThread),
    HC_X(GetThreadId), HC_X(GetCurrentThreadId), HC_X(GetCurrentProcessId), HC_X(GetCurrentThread), HC_X(GetCurrentProcess),
    HC_X(NtCurrentTeb), HC_X(GetProcessId), HC_X(SetThreadPriority), HC_X(GetThreadPriority), HC_X(SetThreadPriorityBoost),
    HC_X(SetPriorityClass), HC_X(GetPriorityClass), HC_X(SetThreadAffinityMask), HC_X(GetProcessAffinityMask),
    HC_X(SwitchToThread), HC_X(GetCurrentProcessorNumber), HC_X(SetThreadDescription), HC_X(IsWow64Process),
    HC_X(ExitProcess), HC_X(TerminateProcess), HC_X(TerminateThread),
    HC_X(GetEnvironmentVariableA), HC_X(GetEnvironmentVariableW), HC_X(SetEnvironmentVariableA), HC_X(SetEnvironmentVariableW),
    HC_X(GetEnvironmentStringsA), HC_X(GetEnvironmentStringsW), HC_X(FreeEnvironmentStringsA), HC_X(FreeEnvironmentStringsW),
    HC_X(ExpandEnvironmentStringsA), HC_X(ExpandEnvironmentStringsW),
    HC_X(GetCommandLineA), HC_X(GetCommandLineW), HC_X(GetStartupInfoA), HC_X(GetStartupInfoW))

/* ntdll bits DXVK & CRTs look up with GetProcAddress */
static volatile int shutdown_in_progress;
static WINAPI BOOLEAN hc_RtlDllShutdownInProgress(void) { return shutdown_in_progress != 0; }
/* timer resolution in 100ns units; Linux hrtimers give us ~0.5ms effective sleeps already */
static WINAPI NTSTATUS hc_NtQueryTimerResolution(ULONG *min, ULONG *max, ULONG *cur) { *min = 156250; *max = 5000; *cur = 5000; return 0; }
static WINAPI NTSTATUS hc_NtSetTimerResolution(ULONG want, BOOLEAN set, ULONG *cur) { (void)set; *cur = want < 5000 ? 5000 : want; return 0; }
HC_EXPORTS("ntdll", ntdll_misc, HC_X(RtlDllShutdownInProgress), HC_X(NtQueryTimerResolution), HC_X(NtSetTimerResolution))
