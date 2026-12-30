/*
 * .NET (Core) programs: which of Microsoft's .NET runtimes a program needs before it starts (review N3).
 *
 * A framework-dependent .NET 5+ program is an apphost (a small native .exe that finds hostfxr.dll in
 * C:\Program Files\dotnet, or Program Files (x86) for a 32-bit one) next to <name>.dll and <name>.runtimeconfig.json,
 * a single-file bundle (the apphost with the runtimeconfig.json inside), or `dotnet.exe <name>.dll`. The
 * runtimeconfig.json names the shared frameworks it needs (runtimeOptions.framework / frameworks: name, version) and
 * the roll-forward policy. When the prefix has no version the policy accepts, the program would show .NET's "You must
 * install .NET" box; instead the loader (src/loader.cpp, redist_start_scan) installs Microsoft's runtime first, with
 * the other runtimes the program lacks, in the install window: the entries dotnet<major>[x86] (Windows Desktop
 * Runtime: Microsoft.NETCore.App and Microsoft.WindowsDesktop.App) and aspnet<major>[x86] (Microsoft.AspNetCore.App) of
 * src/redist.cpp, asked for by the trigger names "dotnet-desktop:<major>" and "aspnetcore:<major>". The architecture is
 * the program's (the process's): an x86 apphost gets the x86 runtime.
 *
 * Roll forward (as hostfxr, dotnet/runtime docs/design/features/framework-version-resolution.md): the policy is the
 * command line's (`dotnet --roll-forward`, `--fx-version`), else DOTNET_ROLL_FORWARD (the program's Windows
 * environment), else the framework reference's rollForward, else runtimeOptions' (rollForward, or the older
 * rollForwardOnNoCandidateFx 0/1/2 with applyPatches), else Minor. A version the policy accepts:
 *   Disable      exactly the requested one
 *   LatestPatch  the same major.minor, patch at least the requested one
 *   Minor, LatestMinor   the same major, at least the requested version
 *   Major, LatestMajor   at least the requested version
 * Prerelease versions count only for a prerelease request (hostfxr takes an installed prerelease when no release fits:
 * here that is an install of a release instead). Of the runtimes Titania can install, the lowest major whose
 * pinned version the policy accepts is installed; none (a .NET 7 program on Minor, a patch newer than the pinned one):
 * said once, nothing installed. Self-contained programs (runtimeconfig.json with includedFrameworks) need nothing.
 * Microsoft.AspNetCore.App needs Microsoft.NETCore.App of its major (the ASP.NET Core Runtime does not have it): the
 * Desktop Runtime of that major comes first when the prefix has none.
 *
 * Cost for other programs (review 135 F3): the apphost test looks only at the program's mapped image, and only at one
 * of at most 2 MiB without a CLR header (an apphost is 100-250 KB): memmem for the 32-byte marker, microseconds.
 */
#include "titania.h"
#include "util/fd_io.h"
#include "util/pe_view.h"
#include <dirent.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <vector>

const char *tt_redist_trigger_version(const char *trigger);   /* redist.cpp: the pinned version of the entry asked for by it */

namespace {

/* ------------------------------------------------------------------ JSON (runtimeconfig.json) */

/* members as a struct of their own: a std::pair of the still incomplete Json is undefined (clang, which builds
 * tests/fuzz/dotnet_fuzz.cpp, rejects it) */
struct JsonMember;
struct Json {
    enum Kind { NUL, BOOL, NUM, STR, ARR, OBJ } kind = NUL;
    std::string str;   /* STR; NUM and BOOL: their text */
    std::vector<JsonMember> obj;
    std::vector<Json> arr;
    Json() = default;
    Json(Json &&) noexcept = default;
    Json &operator=(Json &&) noexcept = default;
    Json(const Json &) = delete;
    Json &operator=(const Json &) = delete;
    ~Json();
    const Json *get(const char *k) const;
};
struct JsonMember { std::string first; Json second; };
Json::~Json()
{
    if (obj.empty() && arr.empty()) return;
    std::vector<Json> work;
    auto drain = [&](Json &j) {
        for (auto &m : j.obj) work.push_back(std::move(m.second));
        j.obj.clear();
        for (auto &a : j.arr) work.push_back(std::move(a));
        j.arr.clear();
    };
    drain(*this);
    while (!work.empty()) {
        Json cur = std::move(work.back());
        work.pop_back();
        drain(cur);
    }
}
const Json *Json::get(const char *k) const
{
    if (kind != OBJ) return nullptr;
    for (const auto &m : obj) if (!strcasecmp(m.first.c_str(), k)) return &m.second;   /* hostfxr: case-insensitive */
    return nullptr;
}

struct Parser {
    const char *p, *end;
    void ws()
    {
        for (;;) {   /* whitespace and comments (runtimeconfig.json files are written by hand too) */
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
            if (end - p >= 2 && p[0] == '/' && p[1] == '/') { while (p < end && *p != '\n') p++; continue; }
            if (end - p >= 2 && p[0] == '/' && p[1] == '*') {
                p += 2;
                while (end - p >= 2 && !(p[0] == '*' && p[1] == '/')) p++;
                p = end - p >= 2 ? p + 2 : end;
                continue;
            }
            return;
        }
    }
    bool string(std::string &out)
    {
        if (p >= end || *p != '"') return false;
        for (p++; p < end && *p != '"'; p++) {
            if (*p != '\\') { out += *p; continue; }
            if (++p >= end) return false;
            switch (*p) {
            case 'n': out += '\n'; break;
            case 't': out += '\t'; break;
            case 'r': out += '\r'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'u': {   /* names and versions are ASCII: anything else only has to be skipped */
                if (end - p < 5) return false;
                unsigned v = (unsigned)strtoul(std::string(p + 1, 4).c_str(), nullptr, 16);
                out += v < 0x80 ? (char)v : '?';
                p += 4;
                break;
            }
            default: out += *p;
            }
        }
        if (p >= end) return false;
        p++;
        return true;
    }
    bool value(Json &root)
    {
        struct Frame {
            Json val;
            std::string key;
        };
        std::vector<Frame> stack;
        for (;;) {
            ws();
            if (p >= end) return false;
            Json done;
            if (*p == '{') {
                Frame f;
                f.val.kind = Json::OBJ;
                p++; ws();
                if (p < end && *p == '}') {
                    p++;
                    done = std::move(f.val);
                } else {
                    stack.push_back(std::move(f));
                    if (!string(stack.back().key)) return false;
                    ws();
                    if (p >= end || *p++ != ':') return false;
                    continue;
                }
            } else if (*p == '[') {
                Frame f;
                f.val.kind = Json::ARR;
                p++; ws();
                if (p < end && *p == ']') {
                    p++;
                    done = std::move(f.val);
                } else {
                    stack.push_back(std::move(f));
                    continue;
                }
            } else if (*p == '"') {
                done.kind = Json::STR;
                if (!string(done.str)) return false;
            } else {
                const char *s = p;
                while (p < end && (isalnum((unsigned char)*p) || *p == '-' || *p == '+' || *p == '.')) p++;
                done.str.assign(s, p);
                if (done.str == "true" || done.str == "false") done.kind = Json::BOOL;
                else if (done.str == "null") done.kind = Json::NUL;
                else if (!done.str.empty() && (isdigit((unsigned char)done.str[0]) || done.str[0] == '-')) done.kind = Json::NUM;
                else return false;
            }
            for (;;) {
                if (stack.empty()) {
                    root = std::move(done);
                    return true;
                }
                Frame &top = stack.back();
                if (top.val.kind == Json::OBJ) {
                    top.val.obj.push_back({ std::move(top.key), std::move(done) });
                    ws();
                    if (p < end && *p == ',') {
                        p++; ws();
                        if (p < end && *p == '}') {
                            p++;
                            done = std::move(top.val);
                            stack.pop_back();
                            continue;
                        }
                        top.key.clear();
                        if (!string(top.key)) return false;
                        ws();
                        if (p >= end || *p++ != ':') return false;
                        break;
                    }
                    if (p >= end || *p++ != '}') return false;
                    done = std::move(top.val);
                    stack.pop_back();
                    continue;
                } else {
                    top.val.arr.push_back(std::move(done));
                    ws();
                    if (p < end && *p == ',') {
                        p++; ws();
                        if (p < end && *p == ']') {
                            p++;
                            done = std::move(top.val);
                            stack.pop_back();
                            continue;
                        }
                        break;
                    }
                    if (p >= end || *p++ != ']') return false;
                    done = std::move(top.val);
                    stack.pop_back();
                    continue;
                }
            }
        }
    }
};

bool parse_json(const std::string &text, Json &out)
{
    Parser ps{ text.data(), text.data() + text.size() };
    if (text.size() >= 3 && !memcmp(text.data(), "\xEF\xBB\xBF", 3)) ps.p += 3;
    if (!ps.value(out)) return false;
    ps.ws();
    return ps.p == ps.end && out.kind == Json::OBJ;
}

/* ------------------------------------------------------------------ versions and roll forward */

struct Ver {
    long v[3] = { 0, 0, 0 };
    std::string pre;   /* "-preview.1": a prerelease */
};
bool parse_ver(const std::string &s, Ver &out)
{
    const char *p = s.c_str();
    for (int i = 0; i < 3; i++) {
        if (!isdigit((unsigned char)*p)) return false;
        char *e;
        out.v[i] = strtol(p, &e, 10);
        p = e;
        if (i < 2 && *p++ != '.') return false;
    }
    if (*p == '-') out.pre = p;
    else if (*p && *p != '+') return false;
    return true;
}
/* <0, 0, >0; a prerelease is below its release; prerelease labels compared as text (enough to order them here) */
int ver_cmp(const Ver &a, const Ver &b)
{
    for (int i = 0; i < 3; i++) if (a.v[i] != b.v[i]) return a.v[i] < b.v[i] ? -1 : 1;
    if (a.pre.empty() != b.pre.empty()) return a.pre.empty() ? 1 : -1;
    return strcmp(a.pre.c_str(), b.pre.c_str());
}
std::string ver_text(const Ver &v) { return std::to_string(v.v[0]) + "." + std::to_string(v.v[1]) + "." + std::to_string(v.v[2]) + v.pre; }

enum RollForward { RF_UNSET = -1, RF_DISABLE, RF_LATEST_PATCH, RF_MINOR, RF_LATEST_MINOR, RF_MAJOR, RF_LATEST_MAJOR };
const char *const RF_NAMES[] = { "Disable", "LatestPatch", "Minor", "LatestMinor", "Major", "LatestMajor" };
RollForward parse_rf(const std::string &s)
{
    for (int i = 0; i < 6; i++) if (!strcasecmp(s.c_str(), RF_NAMES[i])) return (RollForward)i;
    return RF_UNSET;
}
/* rollForwardOnNoCandidateFx (0 none, 1 minor, 2 major) with applyPatches */
RollForward legacy_rf(const Json *no_candidate, const Json *apply_patches)
{
    if (!no_candidate && !apply_patches) return RF_UNSET;
    bool patches = !(apply_patches && apply_patches->str == "false");
    long n = no_candidate ? strtol(no_candidate->str.c_str(), nullptr, 10) : 1;
    if (n == 0) return patches ? RF_LATEST_PATCH : RF_DISABLE;
    return n >= 2 ? RF_MAJOR : RF_MINOR;
}

bool accepts(RollForward rf, const Ver &req, const Ver &have)
{
    if (!have.pre.empty() && req.pre.empty()) return false;   /* releases do not roll to prereleases */
    if (ver_cmp(have, req) < 0) return false;
    switch (rf) {
    case RF_DISABLE: return !ver_cmp(have, req);
    case RF_LATEST_PATCH: return have.v[0] == req.v[0] && have.v[1] == req.v[1];
    case RF_MAJOR: case RF_LATEST_MAJOR: return true;
    default: return have.v[0] == req.v[0];
    }
}

/* ------------------------------------------------------------------ files */

int64_t pread_all(int fd, void *buf, size_t len, int64_t off)
{
    if (off < 0) { errno = EINVAL; return -1; }
    return (int64_t)tt_pread_some(fd, buf, len, (uint64_t)off);
}

bool read_small(const std::string &path, std::string &out, size_t max = SIZE_MAX)
{
    return tt_read_regular_file(path.c_str(), out, max);
}
/* dir/name, name matched in any case: "" when there is none */
std::string child_ci(const std::string &dir, const char *name)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return "";
    std::string hit;
    while (struct dirent *de = readdir(d)) if (!strcasecmp(de->d_name, name)) { hit = dir + "/" + de->d_name; break; }
    closedir(d);
    return hit;
}
/* the versions of a shared framework in the prefix: <Program Files>\dotnet\shared\<name>\<version>\ with the
 * framework's <name>.deps.json in it (an empty directory an uninstall left is no runtime) */
std::vector<Ver> installed_in(const std::string &prefix, bool x86, const std::string &fw)
{
    std::vector<Ver> out;
    std::string d = prefix + "/drive_c";
    for (const char *c : { x86 ? "program files (x86)" : "program files", "dotnet", "shared", fw.c_str() }) {
        d = child_ci(d, c);
        if (d.empty()) return out;
    }
    DIR *dp = opendir(d.c_str());
    if (!dp) return out;
    while (struct dirent *de = readdir(dp)) {
        Ver v;
        if (de->d_name[0] == '.' || !parse_ver(de->d_name, v)) continue;
        if (!child_ci(d + "/" + de->d_name, (fw + ".deps.json").c_str()).empty()) out.push_back(v);
    }
    closedir(dp);
    return out;
}
std::vector<Ver> installed(const std::string &fw) { return installed_in(tt_prefix, sizeof(void *) == 4, fw); }

/* the apphost's placeholder for the single-file bundle: 8 bytes of header offset (0: not a bundle) and the bundle
 * signature (dotnet/runtime src/native/corehost/apphost/bundle_marker.cpp). Every apphost has it. */
const unsigned char BUNDLE_SIG[32] = { 0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                                       0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae };

/* is the program an apphost (1), and for a single-file bundle its runtimeconfig.json in `rc` (2); 0: not an apphost.
 * `base`: its mapped image (headers and sections), `path`: its file (the bundle is appended to the image) */
int apphost_kind(const uint8_t *base, const std::string &path, std::string &rc)
{
    tt_pe_view pe{};
    if (!tt_pe_parse(base, 0x1000u, &pe)) return 0;
    uint32_t clr_rva = 0;
    if (tt_pe_dir(&pe, 14u, &clr_rva, nullptr) && clr_rva) return 0;   /* a CLR header: a .NET Framework program */
    if (pe.size_of_image > (2u << 20)) return 0;                        /* larger than any apphost */
    uint32_t image_size = pe.size_of_image;
    const uint8_t *at = nullptr;
    const uint8_t *sec = base + pe.sections_off;
    for (uint16_t k = 0; k < pe.num_sections && !at; k++, sec += 40) {
        uint32_t vsize = tt_pe_rd32(sec + 8), va = tt_pe_rd32(sec + 12), raw = tt_pe_rd32(sec + 16);
        uint32_t ch = tt_pe_rd32(sec + 36);
        uint32_t n = vsize ? vsize : raw;
        if (!(ch & 0x40000000 /* MEM_READ */) || va >= image_size) continue;
        n = std::min(n, image_size - va);   /* bug (found by tests/fuzz/dotnet_fuzz.cpp): the size check came before this */
        if (n < 40) continue;               /* cut, and a section ending 4 bytes before SizeOfImage searched 4 GiB */
        at = (const uint8_t *)memmem(base + va + 8, n - 8, BUNDLE_SIG, 32);   /* after the 8-byte offset that precedes it */
    }
    if (!at) return 0;
    int64_t off;
    memcpy(&off, at - 8, 8);
    if (off <= 0) return 1;
    struct stat st;
    int fd = tt_open_regular_ro(path.c_str(), &st);
    if (fd < 0) return 1;
    int kind = 1;
    /* the bundle header (src/native/corehost/bundle/header.cpp): major, minor, file count, the bundle id (a 7-bit-encoded
     * length and UTF-8), then from version 2 the deps.json and runtimeconfig.json locations (offset, size) and flags */
    unsigned char h[12 + 5 + 255 + 40];
    int64_t got = off < st.st_size ? pread_all(fd, h, sizeof h, off) : -1;
    if (got >= 17) {   /* bug (review 135 F4): a header near the end of the file was read past what pread returned */
        uint32_t major;
        memcpy(&major, h, 4);
        uint64_t len = 0;
        size_t i = 12;
        bool len_ok = false;
        for (unsigned sh = 0; i < 17; i++, sh += 7) {
            if (sh == 28 && (h[i] & 0xF0u)) break;   /* > 32-bit LEB128 */
            len |= (uint64_t)(h[i] & 0x7fu) << sh;
            if (!(h[i] & 0x80u)) { i++; len_ok = true; break; }
        }
        int64_t rc_off, rc_size;
        if (major >= 2 && len_ok && len <= (uint64_t)got && i + 32 <= (size_t)got - (size_t)len) {
            size_t loc = i + (size_t)len + 16;   /* past the id and the deps.json location */
            memcpy(&rc_off, h + loc, 8);
            memcpy(&rc_size, h + loc + 8, 8);
            /* rc_off + rc_size could overflow (review 135 F4) */
            if (rc_off > 0 && rc_size > 0 && rc_size <= st.st_size && rc_off <= st.st_size - rc_size &&
                (uint64_t)rc_size <= rc.max_size() && tt::try_str_reset_resize(rc, (size_t)rc_size)) {
                if (pread_all(fd, &rc[0], rc.size(), rc_off) == (int64_t)rc.size()) kind = 2;
                else rc.clear();
            }
        }
    }
    close(fd);
    return kind;
}

/* the runtimeconfig.json of `app` (a .dll or the apphost's .exe): <stem>.runtimeconfig.json beside it; for an apphost
 * whose .dll has another name, the only *.runtimeconfig.json in its directory */
bool runtimeconfig_for(const std::string &app, bool apphost, std::string &text, std::string &where)
{
    size_t sl = app.rfind('/'), dot = app.rfind('.');
    std::string dir = sl == std::string::npos ? "." : app.substr(0, sl);
    std::string stem = app.substr(sl == std::string::npos ? 0 : sl + 1, dot != std::string::npos && (sl == std::string::npos || dot > sl) ? dot - (sl + 1) : std::string::npos);
    where = child_ci(dir, (stem + ".runtimeconfig.json").c_str());
    if (where.empty() && apphost) {
        DIR *d = opendir(dir.c_str());
        int found = 0;
        if (d) {
            while (struct dirent *de = readdir(d)) {
                size_t l = strlen(de->d_name);
                if (l > 19 && !strcasecmp(de->d_name + l - 19, ".runtimeconfig.json") && (l < 23 || strncasecmp(de->d_name + l - 23, ".dev", 4))) {
                    found++;
                    where = dir + "/" + de->d_name;
                }
            }
            closedir(d);
        }
        if (found != 1) where.clear();
    }
    return !where.empty() && read_small(where, text);
}

/* the command line's arguments (Windows quoting, enough for the muxer's options and a path) */
std::vector<std::string> split_args(const char *cl)
{
    std::vector<std::string> out;
    const char *p = cl;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        std::string a;
        bool q = false;
        for (; *p && (q || (*p != ' ' && *p != '\t')); p++) {
            if (*p == '"') { q = !q; continue; }
            a += *p;
        }
        out.push_back(a);
    }
    return out;
}

struct Request {
    RollForward rf_cmdline = RF_UNSET;
    std::string fx_version;   /* --fx-version: the first framework at exactly this version */
};

/* the frameworks of runtimeconfig.json text the prefix lacks: their trigger names into `missing` */
void check_config(const std::string &text, const std::string &what, const Request &rq, std::vector<std::string> &missing)
{
    Json root;
    if (!parse_json(text, root)) { fprintf(stderr, "titania: %s is not valid JSON: the .NET runtime it needs is not known\n", what.c_str()); return; }
    const Json *ro = root.get("runtimeOptions");
    if (!ro || ro->kind != Json::OBJ) return;
    if (const Json *inc = ro->get("includedFrameworks"); inc && inc->kind == Json::ARR && !inc->arr.empty()) return;   /* self-contained */
    std::vector<const Json *> fws;
    if (const Json *f = ro->get("framework"); f && f->kind == Json::OBJ) fws.push_back(f);
    if (const Json *fa = ro->get("frameworks"); fa && fa->kind == Json::ARR)
        for (const Json &f : fa->arr) if (f.kind == Json::OBJ) fws.push_back(&f);
    const Json *rfj = ro->get("rollForward");
    RollForward rf_global = rfj && rfj->kind == Json::STR ? parse_rf(rfj->str) : RF_UNSET;
    if (rf_global == RF_UNSET) rf_global = legacy_rf(ro->get("rollForwardOnNoCandidateFx"), ro->get("applyPatches"));
    char *env = tt_env_get("DOTNET_ROLL_FORWARD");   /* the program's Windows environment: what a launcher set for it */
    RollForward rf_env = env ? parse_rf(env) : RF_UNSET;
    free(env);
    bool first = true;
    for (const Json *f : fws) {
        const Json *n = f->get("name"), *v = f->get("version");
        if (!n || n->kind != Json::STR || !v || v->kind != Json::STR) continue;
        std::string name = n->str, lname = name;
        for (char &c : lname) c = (char)tolower((unsigned char)c);
        const char *trig = lname == "microsoft.netcore.app" || lname == "microsoft.windowsdesktop.app" ? "dotnet-desktop:" :
                           lname == "microsoft.aspnetcore.app" ? "aspnetcore:" : nullptr;
        Ver req;
        RollForward rf = rq.rf_cmdline;
        bool fx = first && !rq.fx_version.empty();
        first = false;   /* --fx-version is the first framework's, also when it does not parse (review 135 F5) */
        if (fx) { if (!parse_ver(rq.fx_version, req)) continue; rf = RF_DISABLE; }
        else if (!parse_ver(v->str, req)) continue;
        /* the command line, the environment, the reference's own, runtimeOptions' (bug: the environment came after the
         * runtimeconfig.json's settings, review 135 F2) */
        if (rf == RF_UNSET) rf = rf_env;
        if (rf == RF_UNSET) { const Json *r = f->get("rollForward"); if (r && r->kind == Json::STR) rf = parse_rf(r->str); }
        if (rf == RF_UNSET) rf = legacy_rf(f->get("rollForwardOnNoCandidateFx"), f->get("applyPatches"));
        if (rf == RF_UNSET) rf = rf_global;
        if (rf == RF_UNSET) rf = RF_MINOR;
        bool have = false;
        long have_major = 0;
        for (const Ver &iv : installed(name)) if (accepts(rf, req, iv)) { have = true; have_major = iv.v[0]; break; }
        bool aspnet = !strcmp(trig ? trig : "", "aspnetcore:");
        /* ASP.NET Core of major M runs on Microsoft.NETCore.App M, which its installer does not bring: the Desktop
         * Runtime M first, when the prefix has no NETCore.App M (bug: an ASP.NET-only program got ASP.NET Core and still
         * did not start, review 135 F1) */
        auto netcore_for = [&](long m) {
            for (const Ver &iv : installed("Microsoft.NETCore.App")) if (iv.v[0] == m) return;
            std::string t = "dotnet-desktop:" + std::to_string(m);
            if (tt_redist_trigger_version(t.c_str()) && std::find(missing.begin(), missing.end(), t) == missing.end()) missing.push_back(t);
        };
        if (have && aspnet) netcore_for(have_major);
        if (have || !trig) {
            if (!have) fprintf(stderr, "titania: %s needs the .NET framework %s %s, which Titania cannot install\n", what.c_str(), name.c_str(), ver_text(req).c_str());
            continue;
        }
        /* the lowest major Titania has an installer for whose version the policy accepts; none for a major past any
         * installer (bug, found by tests/fuzz/dotnet_fuzz.cpp: a major of LONG_MAX overflowed the + 20) */
        std::string pick;
        long top = req.v[0] > (1L << 20) ? -1 : rf == RF_MAJOR || rf == RF_LATEST_MAJOR ? req.v[0] + 20 : req.v[0];
        for (long m = req.v[0]; m <= top && pick.empty(); m++) {
            std::string t = trig + std::to_string(m);
            const char *pv = tt_redist_trigger_version(t.c_str());
            Ver p;
            if (pv && parse_ver(pv, p) && accepts(rf, req, p)) pick = t;
        }
        if (pick.empty()) {
            fprintf(stderr, "titania: %s needs %s %s (roll forward: %s); Titania has no installer of a version that satisfies it\n", what.c_str(),
                    name.c_str(), ver_text(req).c_str(), RF_NAMES[rf]);
            continue;
        }
        if (aspnet) netcore_for(strtol(pick.c_str() + 11, nullptr, 10));
        if (std::find(missing.begin(), missing.end(), pick) == missing.end()) missing.push_back(pick);
    }
}

} // namespace

/* src/loader.cpp, redist_start_scan: the .NET runtimes the program `exe` (its host path) needs and the prefix lacks,
 * as trigger names ("dotnet-desktop:8") into `missing` */
void tt_dotnet_missing(const char *exe, const void *image, std::vector<std::string> &missing)
{
    if (!exe || !tt_prefix) return;
    std::string path = exe, text, where;
    const char *b = strrchr(exe, '/');
    b = b ? b + 1 : exe;
    Request rq;
    if (!strcasecmp(b, "dotnet.exe")) {   /* the muxer: dotnet [exec] [host options] <app>.dll [args] */
        std::vector<std::string> a = split_args(tt_cmdline_a ? tt_cmdline_a : "");
        std::string rc_path, app;
        for (size_t i = 1; i < a.size(); i++) {
            const std::string &s = a[i];
            if (s == "exec" && i == 1) continue;
            if ((s == "--runtimeconfig" || s == "--roll-forward" || s == "--fx-version" || s == "--depsfile" || s == "--additionalprobingpath" ||
                 s == "--additional-deps" || s == "--roll-forward-on-no-candidate-fx") && i + 1 < a.size()) {
                if (s == "--runtimeconfig") rc_path = a[i + 1];
                else if (s == "--roll-forward") rq.rf_cmdline = parse_rf(a[i + 1]);
                else if (s == "--fx-version") rq.fx_version = a[i + 1];
                else if (s == "--roll-forward-on-no-candidate-fx") { Json n; n.str = a[i + 1]; rq.rf_cmdline = legacy_rf(&n, nullptr); }
                i++;
                continue;
            }
            if (s.size() > 4 && (!strcasecmp(s.c_str() + s.size() - 4, ".dll") || !strcasecmp(s.c_str() + s.size() - 4, ".exe"))) app = s;
            break;   /* an SDK command (dotnet build) or the application */
        }
        if (app.empty()) return;
        char *u = tt_win_to_unix(rc_path.empty() ? app.c_str() : rc_path.c_str());
        if (!u) return;
        std::string up = u;
        free(u);
        if (!rc_path.empty()) { where = up; if (!read_small(up, text)) return; }
        else if (!runtimeconfig_for(up, false, text, where)) return;
        check_config(text, where, rq, missing);
        return;
    }
    int kind = apphost_kind((const uint8_t *)image, path, text);
    if (!kind) return;
    if (kind == 2) { check_config(text, std::string(b) + " (its runtimeconfig.json)", rq, missing); return; }
    if (runtimeconfig_for(path, true, text, where)) check_config(text, where, rq, missing);
}

/* src/redist.cpp: does the prefix have Microsoft.NETCore.App of this major, any version, for x64 or x86 (what an ASP.NET
 * Core Runtime of that major needs: not only the pinned Desktop Runtime's, review 135 R1) */
bool tt_dotnet_netcore_major(const char *prefix, bool x86, long major)
{
    for (const Ver &v : installed_in(prefix, x86, "Microsoft.NETCore.App")) if (v.v[0] == major) return true;
    return false;
}
