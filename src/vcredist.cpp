/*
 * Microsoft's Visual C++ 2015-2022 redistributable in Titania prefixes.
 *
 * MSVC-built programs run on Microsoft's own msvcp140/vcruntime140/concrt140 when the prefix has
 * them (the loader prefers native files for these, src/loader.cpp); Titania's builtin C++ runtime
 * is the fallback. Titania never ships Microsoft's files: it downloads the official installers at
 * run time and runs them in the prefix as Windows would.
 *
 *   titania --install-vcredist [PREFIX]   download (or take from the cache), verify and install the
 *                                         x64 and x86 runtimes into PREFIX (default: TITANIA_PREFIX
 *                                         or the default prefix), in the foreground with progress
 *   automatically                         once per new prefix (no system.reg yet), in the background:
 *                                         the program starts at once and uses the builtins until
 *                                         the install is done. A failed attempt is retried at a
 *                                         later start (a day later, at most 5 attempts)
 *   TITANIA_VCREDIST=0                    no automatic install
 *
 * Download: the host's curl fetches https://aka.ms/vs/17/release/vc_redist.{x64,x86}.exe (generic
 * User-Agent, https only; TITANIA_VCREDIST_URL_X64/_X86 name another location). Before anything
 * runs, the file's Authenticode signature must check out and chain to Microsoft's code-signing root
 * (Microsoft Root Certificate Authority 2011, compiled in; tt_authenticode_check_file in
 * src/crypto.cpp) with Microsoft Corporation as the signer. Verified installers are cached in
 * $XDG_CACHE_HOME/titania/redist (with a .meta file: sha256, version, last check) and shared by all
 * prefixes; a cached file is re-checked against Microsoft's link after a week (the link redirects to
 * a URL naming the file's SHA-256, so a HEAD request is enough) and used as it is when offline.
 * `titania --clean-cache` removes them.
 *
 * Install: `titania vc_redist.<arch>.exe /install /quiet /norestart /log ...` in the prefix (a WiX
 * Burn bundle running Windows Installer packages), x64 first; a prefix whose runtime is already at
 * least the cached version is skipped. Success means exit code 0/3010/1641/1638, the DLLs in
 * system32 (x64) and SysWOW64 (x86) and HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\<arch>
 * with Installed=1. State: <prefix>/vcredist.state (state=pending|installed|failed, time, attempts,
 * version, reason), serialised by flock on <prefix>/vcredist.lock; the log is <prefix>/vcredist.log,
 * the installers' own logs are C:\windows\temp\vcredist_<arch>.log. The background job is detached
 * from the program's terminal and pipes (spawn_job): everything it says goes to vcredist.log.
 */
#include "titania.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <vector>

extern char **environ;
long tt_authenticode_check_file(const char *unix_path, const unsigned char *const *roots, const size_t *root_lens, int nroots,
                                char *subject, size_t subject_size);

namespace {

constexpr time_t RECHECK_SECS = 7 * 86400;   /* a cached installer is compared with Microsoft's link after a week */
constexpr time_t RETRY_SECS = 86400;         /* a failed automatic install is retried a day later */
constexpr time_t STALE_PENDING_SECS = 2 * 3600;   /* "pending" without a running job: the job died */
constexpr int MAX_ATTEMPTS = 5;
constexpr int INSTALL_TIMEOUT = 20 * 60;
const char *const USER_AGENT = "Titania";
const char *const ARCHS[2] = { "x64", "x86" };

/* Microsoft Root Certificate Authority 2011 (SHA-256 847DF6A7...ED7C61), the root of Microsoft's
 * code-signing chain (Microsoft Code Signing PCA 2011 -> Microsoft Corporation) */
const char MS_ROOT_2011[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIF7TCCA9WgAwIBAgIQP4vItfyfspZDtWnWbELhRDANBgkqhkiG9w0BAQsFADCB\n"
    "iDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1Jl\n"
    "ZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjEyMDAGA1UEAxMp\n"
    "TWljcm9zb2Z0IFJvb3QgQ2VydGlmaWNhdGUgQXV0aG9yaXR5IDIwMTEwHhcNMTEw\n"
    "MzIyMjIwNTI4WhcNMzYwMzIyMjIxMzA0WjCBiDELMAkGA1UEBhMCVVMxEzARBgNV\n"
    "BAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jv\n"
    "c29mdCBDb3Jwb3JhdGlvbjEyMDAGA1UEAxMpTWljcm9zb2Z0IFJvb3QgQ2VydGlm\n"
    "aWNhdGUgQXV0aG9yaXR5IDIwMTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIK\n"
    "AoICAQCygEGqNThNE3IyaCJNuLLx/9VSvGzH9dJKjDbu0cJcfoyKrq8TKG/Ac+M6\n"
    "ztAlqFo6be+ouFmrEyNozQwph9FvgFyPRH9dkAFSWKxRxV8qh9zc2AodwQO5e7BW\n"
    "6KPeZGHCnvjzfLnsDbVU/ky2ZU+I8JxImQxCCwl8MVkXeQZ4KI2JOkwDJb5xalwL\n"
    "54RgpJki49KvhKSn+9GY7Qyp3pSJ4Q6g3MDOmT3qCFK7VnnkH4S6Hri0xElcTzFL\n"
    "h93dBWcmmYDgcRGjuKVB4qRTufcyKYMME782XgSzS0NHL2vikR7TmE/dQgfI6B0S\n"
    "/Jmpaz6SfsjWaTr8ZL22CZ3K/QwLopt3YEsDlKQwaRLWQi3BQUzK3Kr9j1uDRprZ\n"
    "/LHR47PJf0h6zSTwQY9cdNCssBAgBkm3xy0hyFfj0IbzA2j70M5xwYmZSmQBbP3s\n"
    "MJHPQTySx+W6hh1hhMdfgzlirrSSL0fzC/hV66AfWdC7dJse0Hbm8ukG1xDo+mTe\n"
    "acY1logC8Ea4PyeZb8txiSk190gWAjWP1Xl8TQLPX+uKg09FcYj5qQ1OcunCnAfP\n"
    "SRtOBA5jUYxe2ADBVSy2xuDCZU7JNDn1nLPEfuhhbhNfFcRf2X7tHc7uROzLLoax\n"
    "7Dj2cO2rXBPB2Q8Nx4CyVe0096yb5MPa50c8prWPMd/FS6/r8QIDAQABo1EwTzAL\n"
    "BgNVHQ8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUci06AjGQQ7kU\n"
    "BU7h6qfHMdEjiTQwEAYJKwYBBAGCNxUBBAMCAQAwDQYJKoZIhvcNAQELBQADggIB\n"
    "AH9yzw+3xRXbm8BJyiZb/p4T5tPw0tuXX/JLP02zrhmu7deXoKzvqTqjwkGw5biR\n"
    "nhOBJAPmCf0/V0A5ISRW0RAvS0CpNoZLtFNXmvvxfomPEf4YbFGq6O0JlbXlccmh\n"
    "6Yd1phV/yX43VF50k8XDZ8wNT2uoFwxtCJJ+i92Bqi1wIcM9BhS7vyRep4TXPw8h\n"
    "Ir1LAAbblxzYXtTFC1yHblCk6MM4pPvLLMWSZpuFXst6bJN8gClYW1e1QGm6CHmm\n"
    "ZGIVnYeWRbVmIyADixxzoNOieTPgUFmG2y/lAiXqcyqfABTINseSO+lOAOzYVgm5\n"
    "M0kS0lQLAausR7aRKX1MtHWAUgHoyoL2n8ysnI8X6i8msKtyrAv+nlEex0NVZ09R\n"
    "s1fWtuzuUrc66U7h14GIvE+OdbtLqPA1qibUZ2dJsnBMO5PcHd94kIZysjik0dyS\n"
    "TclY6ysSXNQ7roxrsIPlAT/4CTL2kzU0Iq/dNw13CYArzUgA8YyZGUcFAenRv9FO\n"
    "0OYoQzeZpApKCNmacXPSqs0xE2N2oTdvkjgefRI8ZjLny23h/FKJ3crWZgWalmG+\n"
    "oijHHKOnNlA8OqTfSm7mhzvO6/DggTedEzxSjr25HTTGHdUKaj2YKXCMiSrRq4IQ\n"
    "SB/c9O+lxbtVGjhjhE63bK2VVOxlIhBJF7jAHscPrFRH\n"
    "-----END CERTIFICATE-----\n";

/* ------------------------------------------------------------------ small helpers */

bool is_file(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISREG(st.st_mode); }
bool exists(const std::string &p) { struct stat st; return !lstat(p.c_str(), &st); }
void mkdirs(const std::string &p)
{
    for (size_t i = 1; i < p.size(); i++) if (p[i] == '/') mkdir(p.substr(0, i).c_str(), 0755);
    mkdir(p.c_str(), 0755);
}
bool read_text(const std::string &path, std::string &out)
{
    out.clear();
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[65536]; ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0) out.append(buf, (size_t)n);
    close(fd);
    return n == 0;
}
bool write_atomic(const std::string &path, const std::string &data)
{
    std::string tmp = path + ".tmp-" + std::to_string(getpid());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = write(fd, data.data(), data.size()) == (ssize_t)data.size();
    ok = !close(fd) && ok;
    if (ok && !rename(tmp.c_str(), path.c_str())) return true;
    unlink(tmp.c_str());
    return false;
}
/* key=value lines */
std::string kv_get(const std::string &text, const char *key)
{
    size_t kl = strlen(key), p = 0;
    while (p < text.size()) {
        size_t e = text.find('\n', p);
        if (e == std::string::npos) e = text.size();
        if (e - p > kl && !text.compare(p, kl, key) && text[p + kl] == '=') return text.substr(p + kl + 1, e - p - kl - 1);
        p = e + 1;
    }
    return "";
}
std::string cache_dir()
{
    const char *x = getenv("XDG_CACHE_HOME"), *h = getenv("HOME");
    if (x && *x) return std::string(x) + "/titania/redist";
    if (h && *h) return std::string(h) + "/.cache/titania/redist";
    return "";
}
std::string default_prefix()
{
    const char *p = getenv("TITANIA_PREFIX");
    if (p && *p) return p;
    const char *h = getenv("HOME");
    return std::string(h ? h : "/tmp") + "/.local/share/titania/default";
}
std::string self_exe()
{
    char b[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1);
    if (n <= 0) return "";
    b[n] = 0;
    return b;
}

std::string sha256_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    std::vector<unsigned char> buf(1 << 20);
    ssize_t n;
    while ((n = read(fd, buf.data(), buf.size())) > 0) EVP_DigestUpdate(c, buf.data(), (size_t)n);
    close(fd);
    unsigned char h[32]; unsigned hl = 0;
    EVP_DigestFinal_ex(c, h, &hl);
    EVP_MD_CTX_free(c);
    if (n < 0) return "";
    static const char hex[] = "0123456789abcdef";
    std::string s;
    for (unsigned i = 0; i < hl; i++) { s += hex[h[i] >> 4]; s += hex[h[i] & 15]; }
    return s;
}

/* the FileVersion of a PE file's VS_FIXEDFILEINFO ("14.44.35211.0"); "" when it has none */
std::string pe_version(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string r;
    uint8_t h[4096];
    ssize_t n = pread(fd, h, sizeof h, 0);
    auto u16 = [&](size_t o) { return (uint32_t)(h[o] | h[o + 1] << 8); };
    auto u32 = [&](size_t o) { return u16(o) | u16(o + 2) << 16; };
    if (n >= 0x40 && h[0] == 'M' && h[1] == 'Z') {
        uint32_t pe = u32(0x3c);
        if (pe + 24 <= (uint32_t)n - 4 && !memcmp(h + pe, "PE\0\0", 4)) {
            uint32_t nsec = u16(pe + 6), opt = u16(pe + 20), sec = pe + 24 + opt;
            for (uint32_t i = 0; i < nsec && sec + 40 * (i + 1) <= (uint32_t)n; i++) {
                const uint8_t *s = h + sec + 40 * i;
                if (memcmp(s, ".rsrc", 6)) continue;
                uint32_t raw = (uint32_t)(s[16] | s[17] << 8 | s[18] << 16 | (uint32_t)s[19] << 24);
                uint32_t off = (uint32_t)(s[20] | s[21] << 8 | s[22] << 16 | (uint32_t)s[23] << 24);
                if (raw > (16u << 20)) raw = 16u << 20;
                std::vector<uint8_t> d(raw);
                if (pread(fd, d.data(), raw, off) != (ssize_t)raw) break;
                for (size_t o = 0; o + 52 <= d.size(); o += 4) {
                    if (d[o] != 0xBD || d[o + 1] != 0x04 || d[o + 2] != 0xEF || d[o + 3] != 0xFE) continue;
                    auto w = [&](size_t q) { return (unsigned)(d[q] | d[q + 1] << 8); };
                    r = std::to_string(w(o + 10)) + "." + std::to_string(w(o + 8)) + "." + std::to_string(w(o + 14)) + "." + std::to_string(w(o + 12));
                    break;
                }
                break;
            }
        }
    }
    close(fd);
    return r;
}
/* "14.44.35211.0" vs "v14.40.33810.00": <0, 0, >0 */
int version_cmp(const std::string &a, const std::string &b)
{
    const char *p = a.c_str(), *q = b.c_str();
    if (*p == 'v') p++;
    if (*q == 'v') q++;
    for (int i = 0; i < 4; i++) {
        unsigned long x = strtoul(p, (char **)&p, 10), y = strtoul(q, (char **)&q, 10);
        if (x != y) return x < y ? -1 : 1;
        if (*p == '.') p++;
        if (*q == '.') q++;
    }
    return 0;
}
std::string short_version(const std::string &v)   /* "v14.44.35211.00" -> "14.44.35211" */
{
    std::string s = v[0] == 'v' ? v.substr(1) : v;
    size_t d = s.rfind('.');
    if (std::count(s.begin(), s.end(), '.') == 3 && d != std::string::npos) s.resize(d);
    return s;
}

/* ------------------------------------------------------------------ output */

struct Out {
    bool fg = false;     /* foreground: progress and results on stderr */
    FILE *log = nullptr;
    void say(const char *fmt, ...) __attribute__((format(printf, 2, 3)))
    {
        char b[2048];
        va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
        if (fg) fprintf(stderr, "%s\n", b);
        if (log) {
            time_t t = time(nullptr); struct tm tm; localtime_r(&t, &tm);
            char ts[32]; strftime(ts, sizeof ts, "%F %T", &tm);
            fprintf(log, "%s %s\n", ts, b);
            fflush(log);
        }
    }
};

/* ------------------------------------------------------------------ child processes */

struct RunOpts {
    std::vector<std::string> set_env, unset_env;
    int out_fd = -1;          /* stdout and stderr of the child; -1: inherit */
    bool err_inherit = false; /* keep stderr even with out_fd (curl's progress bar) */
    std::string *capture = nullptr;   /* stdout into a string instead */
    int timeout = 0;          /* seconds; the process group is killed after that */
};
/* fork + exec, wait; the exit code, 128+signal, or -1 when it could not run */
int run(const std::vector<std::string> &argv, const RunOpts &o)
{
    std::vector<std::string> env;
    for (char **e = environ; *e; e++) {
        const char *eq = strchr(*e, '=');
        if (!eq) continue;
        std::string name(*e, (size_t)(eq - *e));
        bool drop = name == "TITANIA_SPAWN_FD" || name == "TITANIA_RAW_ARGS" || name == "TITANIA_MSI_DELEGATED";
        for (const std::string &u : o.unset_env) drop |= name == u;
        for (const std::string &s : o.set_env) drop |= !s.compare(0, name.size() + 1, name + "=");
        if (!drop) env.push_back(*e);
    }
    for (const std::string &s : o.set_env) env.push_back(s);
    std::vector<char *> av, ev;
    for (const std::string &a : argv) av.push_back((char *)a.c_str());
    av.push_back(nullptr);
    for (const std::string &e : env) ev.push_back((char *)e.c_str());
    ev.push_back(nullptr);
    int pfd[2] = { -1, -1 };
    if (o.capture && pipe2(pfd, O_CLOEXEC)) return -1;
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) { if (pfd[0] >= 0) { close(pfd[0]); close(pfd[1]); } close(devnull); return -1; }
    if (pid == 0) {
        setpgid(0, 0);
        sigset_t none; sigemptyset(&none); sigprocmask(SIG_SETMASK, &none, nullptr);
        dup2(devnull, 0);
        if (o.capture) dup2(pfd[1], 1);
        else if (o.out_fd >= 0) dup2(o.out_fd, 1);
        if (o.out_fd >= 0 && !o.err_inherit) dup2(o.out_fd, 2);
        syscall(SYS_close_range, 3u, ~0u, 0u);
        execvpe(av[0], av.data(), ev.data());
        _exit(127);
    }
    close(devnull);
    if (o.capture) {
        close(pfd[1]);
        char b[4096]; ssize_t n;
        while ((n = read(pfd[0], b, sizeof b)) > 0) o.capture->append(b, (size_t)n);
        close(pfd[0]);
    }
    time_t start = time(nullptr);
    int st = 0;
    for (;;) {
        pid_t w = waitpid(pid, &st, o.timeout ? WNOHANG : 0);
        if (w == pid) break;
        if (w < 0 && errno != EINTR) return -1;
        if (o.timeout && time(nullptr) - start > o.timeout) {
            kill(-pid, SIGKILL);
            waitpid(pid, &st, 0);
            return 128 + SIGKILL;
        }
        if (o.timeout) poll(nullptr, 0, 200);
    }
    if (o.timeout) kill(-pid, SIGKILL);   /* what the installer left running in its group */
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
bool have_curl()
{
    const char *path = getenv("PATH");
    std::string p = path ? path : "/usr/bin:/bin";
    size_t s = 0;
    while (s <= p.size()) {
        size_t e = p.find(':', s);
        if (e == std::string::npos) e = p.size();
        std::string d = p.substr(s, e - s);
        if (!d.empty() && !access((d + "/curl").c_str(), X_OK)) return true;
        s = e + 1;
    }
    return false;
}

/* ------------------------------------------------------------------ verification */

std::vector<unsigned char> pem_to_der(const char *pem, size_t len)
{
    std::vector<unsigned char> der;
    BIO *b = BIO_new_mem_buf(pem, (int)len);
    X509 *x = PEM_read_bio_X509(b, nullptr, nullptr, nullptr);
    BIO_free(b);
    if (!x) return der;
    unsigned char *p = nullptr;
    int n = i2d_X509(x, &p);
    if (n > 0) der.assign(p, p + n);
    OPENSSL_free(p);
    X509_free(x);
    return der;
}
const char *trust_text(long r)
{
    switch ((unsigned long)r) {
    case 0x800B0100: return "it is not signed";
    case 0x80096010: return "its signature does not match its contents (changed or damaged)";
    case 0x800B0109: return "it is not signed by Microsoft (the certificate chain does not end at Microsoft's root)";
    case 0x800B010A: return "its certificate chain is broken";
    case 0x800B0110: return "its certificate is not for code signing";
    case 0x80092003: return "it cannot be read";
    }
    return "its signature is not valid";
}
/* the Authenticode signature chains to Microsoft's root and names Microsoft Corporation as signer.
 * TITANIA_VCREDIST_TEST_ROOT (a PEM file) replaces the root, for the tests' fixtures. */
bool verify(const std::string &path, std::string &why)
{
    std::vector<unsigned char> root;
    if (const char *t = getenv("TITANIA_VCREDIST_TEST_ROOT")) {
        std::string pem;
        if (read_text(t, pem)) root = pem_to_der(pem.data(), pem.size());
    } else root = pem_to_der(MS_ROOT_2011, sizeof MS_ROOT_2011 - 1);
    if (root.empty()) { why = "the trusted root certificate could not be read"; return false; }
    const unsigned char *roots[1] = { root.data() };
    size_t lens[1] = { root.size() };
    char subject[512];
    long r = tt_authenticode_check_file(path.c_str(), roots, lens, 1, subject, sizeof subject);
    if (r) { why = std::string("the signature check failed: ") + trust_text(r); return false; }
    if (!strstr(subject, "/O=Microsoft Corporation")) {
        why = std::string("the signature check failed: the signer is not Microsoft Corporation (") + subject + ")";
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ download and cache */

std::string url_for(const char *arch)
{
    const char *e = getenv(!strcmp(arch, "x64") ? "TITANIA_VCREDIST_URL_X64" : "TITANIA_VCREDIST_URL_X86");
    if (e && *e) return e;
    return std::string("https://aka.ms/vs/17/release/vc_redist.") + arch + ".exe";
}
/* the 64-hex-digit path component Microsoft's download URLs carry (the file's SHA-256), lowercase */
std::string url_sha256(const std::string &url)
{
    size_t s = 0;
    while ((s = url.find('/', s)) != std::string::npos) {
        size_t e = url.find_first_of("/?#", s + 1);
        if (e == std::string::npos) e = url.size();
        if (e - s - 1 == 64 && url.find_first_not_of("0123456789abcdefABCDEF", s + 1) >= e) {
            std::string h = url.substr(s + 1, 64);
            for (char &c : h) c = (char)tolower((unsigned char)c);
            return h;
        }
        s = e;
    }
    return "";
}
std::vector<std::string> curl_base()
{
    return { "curl", "-fL", "--proto", "=https,file", "--proto-redir", "=https", "-A", USER_AGENT };
}

struct Installer { std::string path, version, sha256; bool from_cache = false; };

/* a verified installer for arch: the cache when it is recent (or Microsoft's link still names it, or
 * we are offline), else a fresh download */
bool obtain(const char *arch, Out &out, Installer &inst, std::string &why)
{
    std::string dir = cache_dir();
    if (dir.empty()) { why = "no cache directory (neither XDG_CACHE_HOME nor HOME is set)"; return false; }
    mkdirs(dir);
    std::string file = dir + "/vc_redist." + arch + ".exe", metaf = file + ".meta", url = url_for(arch), meta;
    bool cached = is_file(file) && read_text(metaf, meta) && !kv_get(meta, "sha256").empty();
    time_t now = time(nullptr), checked = cached ? (time_t)strtoll(kv_get(meta, "checked").c_str(), nullptr, 10) : 0;
    auto use_cache = [&](const char *note) {
        std::string w;
        if (sha256_file(file) != kv_get(meta, "sha256") || !verify(file, w)) {
            out.say("%s: the cached installer is damaged (%s); removing it", arch, w.empty() ? "checksum mismatch" : w.c_str());
            unlink(file.c_str()); unlink(metaf.c_str());
            return false;
        }
        inst.path = file; inst.version = kv_get(meta, "version"); inst.sha256 = kv_get(meta, "sha256"); inst.from_cache = true;
        out.say("%s: using the cached installer %s (version %s%s)", arch, file.c_str(), inst.version.c_str(), note);
        return true;
    };
    auto touch_meta = [&]() {
        std::string m = "sha256=" + kv_get(meta, "sha256") + "\nversion=" + kv_get(meta, "version") + "\nchecked=" + std::to_string(now) + "\nurl=" + url + "\n";
        write_atomic(metaf, m);
    };
    if (cached && now - checked < RECHECK_SECS && now >= checked) return use_cache("");
    if (!have_curl()) {
        if (cached && use_cache(", not re-checked: curl is not installed")) return true;
        why = "curl is not installed (Titania downloads Microsoft's installer with it)";
        return false;
    }
    std::string latest;
    if (cached) {   /* does Microsoft's link still point at the cached file? */
        std::vector<std::string> a = curl_base();
        a.insert(a.end(), { "-sSI", "--max-time", "60", "-o", "/dev/null", "-w", "%{url_effective}", url });
        std::string eff;
        RunOpts o; o.capture = &eff; o.timeout = 90;
        if (out.log) o.out_fd = fileno(out.log);
        int rc = run(a, o);
        latest = rc == 0 ? url_sha256(eff) : "";
        if (rc != 0) {
            if (use_cache(", not re-checked: Microsoft's site is unreachable")) return true;
        } else if (!latest.empty() && latest == kv_get(meta, "sha256")) {
            touch_meta();
            return use_cache(", still the current one");
        }
    }
    std::string tmp = dir + "/.vc_redist." + std::string(arch) + ".part-" + std::to_string(getpid());
    out.say("%s: downloading %s", arch, url.c_str());
    std::vector<std::string> a = curl_base();
    a.insert(a.end(), { "--retry", "2", "--connect-timeout", "30", out.fg ? "-#" : "-sS", "-o", tmp, url });
    RunOpts o; o.timeout = 30 * 60;
    if (out.log) { o.out_fd = fileno(out.log); o.err_inherit = out.fg; }
    int rc = run(a, o);
    if (rc != 0) {
        unlink(tmp.c_str());
        if (cached && use_cache(", the download failed")) return true;
        why = rc == -1 || rc == 127 ? "curl could not be started" : "the download failed (offline? curl exit code " + std::to_string(rc) + ")";
        return false;
    }
    std::string sum = sha256_file(tmp);
    std::string want = url_sha256(url);   /* a direct download.visualstudio.microsoft.com link names its checksum */
    if (!want.empty() && sum != want) { unlink(tmp.c_str()); why = "the downloaded file does not have the SHA-256 its URL names"; return false; }
    if (!verify(tmp, why)) { unlink(tmp.c_str()); return false; }
    std::string ver = pe_version(tmp);
    if (rename(tmp.c_str(), file.c_str())) { unlink(tmp.c_str()); why = "cannot write to the cache " + dir + ": " + strerror(errno); return false; }
    write_atomic(metaf, "sha256=" + sum + "\nversion=" + ver + "\nchecked=" + std::to_string(now) + "\nurl=" + url + "\n");
    inst.path = file; inst.version = ver; inst.sha256 = sum; inst.from_cache = false;
    out.say("%s: signature OK (Microsoft Corporation), version %s, cached in %s", arch, ver.c_str(), dir.c_str());
    return true;
}

/* ------------------------------------------------------------------ the prefix */

/* HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\<arch> in <prefix>/system.reg: its Version
 * when Installed=1, else "" */
std::string installed_version(const std::string &prefix, const char *arch)
{
    std::string reg;
    if (!read_text(prefix + "/system.reg", reg)) return "";
    std::string want = std::string("[software\\\\microsoft\\\\visualstudio\\\\14.0\\\\vc\\\\runtimes\\\\") + arch + "]";
    size_t p = 0;
    while (p < reg.size()) {
        size_t e = reg.find('\n', p);
        if (e == std::string::npos) e = reg.size();
        if (e - p > want.size() && !strncasecmp(reg.c_str() + p, want.c_str(), want.size())) {
            bool installed = false; std::string ver;
            for (size_t q = e + 1; q < reg.size() && reg[q] != '[';) {
                size_t qe = reg.find('\n', q);
                if (qe == std::string::npos) qe = reg.size();
                std::string line = reg.substr(q, qe - q);
                if (!strncasecmp(line.c_str(), "\"Installed\"=dword:", 18)) installed = strtoul(line.c_str() + 18, nullptr, 16) == 1;
                if (!strncasecmp(line.c_str(), "\"Version\"=sz:\"", 14) && line.size() > 15) ver = line.substr(14, line.size() - 15);
                q = qe + 1;
            }
            return installed ? (ver.empty() ? "0" : ver) : "";
        }
        p = e + 1;
    }
    return "";
}
bool file_ci(const std::string &dir, const char *name)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return false;
    bool found = false;
    while (struct dirent *de = readdir(d)) if (!strcasecmp(de->d_name, name)) { found = true; break; }
    closedir(d);
    return found;
}
std::string sysdir(const std::string &prefix, const char *arch)
{
    return prefix + (!strcmp(arch, "x64") ? "/drive_c/windows/system32" : "/drive_c/windows/SysWOW64");
}

/* run the installer in the prefix; true when Windows would call it installed */
bool install_one(const std::string &prefix, const char *arch, const Installer &inst, Out &out, bool background, std::string &why)
{
    std::string self = self_exe();
    std::string winlog = std::string("C:\\windows\\temp\\vcredist_") + arch + ".log";
    std::vector<std::string> a = { self, "--", inst.path, "/install", "/quiet", "/norestart", "/log", winlog };
    RunOpts o;
    o.set_env = { "TITANIA_PREFIX=" + prefix, "TITANIA_VCREDIST=0" };
    if (background) o.unset_env = { "WAYLAND_DISPLAY" };   /* quiet: no window should appear anyway */
    if (out.log) o.out_fd = fileno(out.log);
    o.timeout = INSTALL_TIMEOUT;
    out.say("%s: installing (%s /install /quiet /norestart)", arch, inst.path.c_str());
    unlink((prefix + "/drive_c/windows/temp/vcredist_" + arch + ".log").c_str());
    int rc = run(a, o);
    /* a Linux exit status keeps 8 bits of the Windows exit code (1603, 3010...): Burn's log has all of it */
    std::string blog;
    if (rc >= 0 && rc < 128 + SIGKILL && read_text(prefix + "/drive_c/windows/temp/vcredist_" + arch + ".log", blog)) {
        size_t at = blog.rfind("]i007: Exit code: 0x");
        if (at != std::string::npos) {
            unsigned long code = strtoul(blog.c_str() + at + 20, nullptr, 16);
            if ((code & 255) == (unsigned long)rc) rc = (int)code;
        }
    }
    std::string iv = installed_version(prefix, arch);
    bool files = file_ci(sysdir(prefix, arch), "msvcp140.dll") && file_ci(sysdir(prefix, arch), "vcruntime140.dll");
    if (rc != 0 && rc != 3010 && rc != 1641 && rc != 1638) {
        if (rc == 128 + SIGKILL) why = std::string(arch) + " installer timed out";
        else if (rc == 2) why = std::string(arch) + " installer could not start (it is a 32-bit program: is Titania's 32-bit runtime installed?)";
        else why = std::string(arch) + " installer failed with exit code " + std::to_string(rc) + (rc < 256 ? " (low 8 bits)" : "");
        why += "; see " + prefix + "/drive_c/windows/temp/vcredist_" + arch + ".log";
        return false;
    }
    if (iv.empty() || !files) {
        why = std::string(arch) + " installer exited with " + std::to_string(rc) + " but the runtime is not registered in the prefix";
        return false;
    }
    out.say("%s: installed %s%s", arch, short_version(iv).c_str(), rc == 3010 || rc == 1641 ? " (the installer asked for a restart; not needed here)" : "");
    return true;
}

/* ------------------------------------------------------------------ state */

std::string state_path(const std::string &prefix) { return prefix + "/vcredist.state"; }
std::string lock_path(const std::string &prefix) { return prefix + "/vcredist.lock"; }
struct State { std::string state, reason, version; time_t time = 0; int attempts = 0; };
State load_state(const std::string &prefix)
{
    State s; std::string t;
    if (!read_text(state_path(prefix), t)) return s;
    s.state = kv_get(t, "state"); s.reason = kv_get(t, "reason"); s.version = kv_get(t, "version");
    s.time = (time_t)strtoll(kv_get(t, "time").c_str(), nullptr, 10);
    s.attempts = atoi(kv_get(t, "attempts").c_str());
    return s;
}
void save_state(const std::string &prefix, const State &s)
{
    std::string reason = s.reason;
    for (char &c : reason) if (c == '\n') c = ' ';
    write_atomic(state_path(prefix), "state=" + s.state + "\ntime=" + std::to_string((long long)s.time) + "\nattempts=" +
                                         std::to_string(s.attempts) + "\nversion=" + s.version + "\nreason=" + reason + "\n");
}

/* the whole install for one prefix; 0 = installed (or already there) */
int install_prefix(std::string prefix, bool fg)
{
    mkdirs(prefix);
    if (char *r = realpath(prefix.c_str(), nullptr)) { prefix = r; free(r); }
    int lk = open(lock_path(prefix).c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (lk < 0) { fprintf(stderr, "titania: cannot write to the prefix %s: %s\n", prefix.c_str(), strerror(errno)); return 1; }
    if (flock(lk, LOCK_EX | LOCK_NB)) {
        if (!fg) { close(lk); return 0; }   /* another job is at it */
        fprintf(stderr, "titania: waiting for the Visual C++ runtime install that is running in %s\n", prefix.c_str());
        flock(lk, LOCK_EX);
    }
    Out out; out.fg = fg;
    std::string logp = prefix + "/vcredist.log";
    struct stat ls;
    out.log = fopen(logp.c_str(), !stat(logp.c_str(), &ls) && ls.st_size > (1 << 20) ? "we" : "ae");
    if (fg) fprintf(stderr, "titania: Microsoft Visual C++ 2015-2022 runtime for %s\n", prefix.c_str());
    if (out.log) { out.fg = false; out.say("---- %s install into %s", fg ? "foreground" : "background", prefix.c_str()); out.fg = fg; }
    State st = load_state(prefix);
    st.attempts++;
    st.state = "pending"; st.time = time(nullptr); st.reason.clear();
    save_state(prefix, st);

    std::string why;
    Installer inst[2];
    bool ok = true;
    for (int i = 0; i < 2 && ok; i++) ok = obtain(ARCHS[i], out, inst[i], why);
    std::string versions;
    for (int i = 0; i < 2 && ok; i++) {
        std::string have = installed_version(prefix, ARCHS[i]);
        if (!have.empty() && !inst[i].version.empty() && version_cmp(have, inst[i].version) >= 0 &&
            file_ci(sysdir(prefix, ARCHS[i]), "msvcp140.dll")) {
            out.say("%s: %s is already installed", ARCHS[i], short_version(have).c_str());
        } else ok = install_one(prefix, ARCHS[i], inst[i], out, !fg, why);
        if (ok) versions += std::string(versions.empty() ? "" : ", ") + ARCHS[i] + " " + short_version(installed_version(prefix, ARCHS[i]));
    }
    st.time = time(nullptr);
    if (ok) {
        st.state = "installed"; st.version = versions; st.reason.clear();
        save_state(prefix, st);
        if (fg) fprintf(stderr, "titania: the Microsoft Visual C++ runtime is installed (%s)\n", versions.c_str());
        else { out.say("installed (%s)", versions.c_str()); }
    } else {
        st.state = "failed"; st.reason = why;
        save_state(prefix, st);
        out.say("failed: %s", why.c_str());
        /* the background job's stderr is the log, which has the line above */
        if (fg) fprintf(stderr, "titania: the Microsoft Visual C++ runtime was not installed: %s. Programs use Titania's builtin C++ runtime "
                                "(retry: titania --install-vcredist %s)\n", why.c_str(), prefix.c_str());
    }
    if (out.log) fclose(out.log);
    close(lk);
    return ok ? 0 : 1;
}

bool job_running(const std::string &prefix)
{
    int lk = open(lock_path(prefix).c_str(), O_RDWR | O_CLOEXEC);
    if (lk < 0) return false;
    bool busy = flock(lk, LOCK_EX | LOCK_NB) != 0;
    close(lk);
    return busy;
}

/* `titania --vcredist-job PREFIX`, detached from this process and from whatever it runs in: it
 * outlives the program, so it must not hold the program's terminal or pipes (bug: it inherited
 * stdout/stderr, so its output came after the shell prompt and `titania app.exe | tee log` did not
 * end before the install did). A double fork with its own session (no controlling terminal, no
 * SIGHUP or job control from the caller's shell), stdin from /dev/null, stdout and stderr appended
 * to <prefix>/vcredist.log, no other descriptor; the intermediate child exits at once, so nothing
 * waits for the job. */
void spawn_job(const std::string &prefix, const char *notice)
{
    std::string self = self_exe();
    if (self.empty()) return;
    std::string logp = prefix + "/vcredist.log";
    int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nullfd < 0) return;
    int logfd = open(logp.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (logfd < 0) logfd = nullfd;   /* an unwritable prefix: the job fails there anyway */
    const char *argv[] = { self.c_str(), "--vcredist-job", prefix.c_str(), nullptr };
    fprintf(stderr, "titania: %s\n", notice);
    int pfd[2];   /* the job's pid, for the trace */
    if (pipe2(pfd, O_CLOEXEC)) pfd[0] = pfd[1] = -1;
    pid_t pid = fork();
    if (pid == 0) {   /* async-signal-safe calls only: the parent has threads */
        setsid();
        pid_t job = fork();
        if (job == 0) {
            sigset_t none; sigemptyset(&none); sigprocmask(SIG_SETMASK, &none, nullptr);
            dup2(nullfd, 0);
            dup2(logfd, 1);
            dup2(logfd, 2);
            syscall(SYS_close_range, 3u, ~0u, 0u);
            execv(argv[0], (char *const *)argv);
            _exit(127);
        }
        if (pfd[1] >= 0 && write(pfd[1], &job, sizeof job) < 0) {}
        _exit(0);
    }
    if (pfd[1] >= 0) close(pfd[1]);
    if (logfd != nullfd) close(logfd);
    close(nullfd);
    pid_t job = -1;
    if (pid > 0) {
        if (pfd[0] >= 0 && read(pfd[0], &job, sizeof job) != (ssize_t)sizeof job) job = -1;
        int st;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    }
    if (pfd[0] >= 0) close(pfd[0]);
    if (job > 0) TT_TRACE("vcredist: background install started (pid %d, own session, detached), log: %s\n", (int)job, logp.c_str());
    else TT_TRACE("vcredist: the background install could not be started\n");
}

} // namespace

/* prefix_init (src/process.cpp): a new prefix (fresh: no registry hive and no state yet) gets the
 * runtime in the background, once; a failed attempt is retried at a later start. Cheap otherwise:
 * one small file read. */
void tt_vcredist_prefix_hook(const char *prefix, bool fresh)
{
    const char *e = getenv("TITANIA_VCREDIST");
    if (e && !strcmp(e, "0")) return;
    std::string p = prefix;
    if (fresh) {
        int fd = open(state_path(p).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd < 0) return;   /* another process of this new prefix got there first */
        std::string s = "state=pending\ntime=" + std::to_string((long long)time(nullptr)) + "\nattempts=0\n";
        if (write(fd, s.data(), s.size()) < 0) {}
        close(fd);
        spawn_job(p, "installing Microsoft's Visual C++ runtime into this new prefix in the background (TITANIA_VCREDIST=0 turns this off)");
        return;
    }
    if (!exists(state_path(p))) return;   /* prefixes from before: titania --install-vcredist */
    State s = load_state(p);
    time_t now = time(nullptr);
    bool retry = (s.state == "failed" && s.attempts < MAX_ATTEMPTS && (now - s.time >= RETRY_SECS || now < s.time)) ||
                 (s.state == "pending" && (now - s.time >= STALE_PENDING_SECS || now < s.time));
    if (!retry || job_running(p)) return;
    s.time = now;   /* other processes starting now do not retry as well */
    save_state(p, s);
    spawn_job(p, "retrying the install of Microsoft's Visual C++ runtime into this prefix in the background");
}

/* `titania --clean-cache`: the cached installers (before the image cache, which removes
 * $XDG_CACHE_HOME/titania when it is empty) */
void tt_vcredist_cache_clean(void)
{
    std::string d = cache_dir();
    if (d.empty()) return;
    DIR *dp = opendir(d.c_str());
    if (!dp) return;
    unsigned n = 0; uint64_t bytes = 0;
    while (struct dirent *de = readdir(dp)) {
        const char *s = de->d_name;
        bool ours = !strncmp(s, "vc_redist.", 10) || !strncmp(s, ".vc_redist.", 11);
        if (!ours) continue;
        struct stat st;
        if (fstatat(dirfd(dp), s, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
        if (unlinkat(dirfd(dp), s, 0)) continue;
        bytes += (uint64_t)st.st_blocks * 512;
        if (!strcmp(s + strlen(s) - 4, ".exe")) n++;
    }
    closedir(dp);
    bool gone = !rmdir(d.c_str());
    printf("removed %u cached redistributable installer%s (%.1f MiB) from %s%s\n", n, n == 1 ? "" : "s", bytes / 1048576.0, d.c_str(),
           gone ? "" : " (the directory holds other files and was kept)");
}

/* main(): --install-vcredist [PREFIX] (foreground) and --vcredist-job PREFIX (the background job) */
int tt_vcredist_main(int argc, char **argv, int ai)
{
    const char *arg = ai + 1 < argc ? argv[ai + 1] : nullptr;
    if (!strcmp(argv[ai], "--vcredist-job")) {
        if (!arg) return 2;
        return install_prefix(arg, false);
    }
    return install_prefix(arg ? arg : default_prefix(), true);
}
