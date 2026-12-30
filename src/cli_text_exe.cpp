/*
 * Builtin text and file CLI programs: xcopy.exe, find.exe, findstr.exe, fc.exe.
 * Wired via src/builtin_programs.cpp; run through Windows APIs only (src/cli_internal.h).
 */
#include "cli_internal.h"
#include "util/host_io.h"
#include "util/copy_over.h"
#include "util/find_end.h"
#include "util/try_alloc.h"
#include "util/win_path.h"
#include <algorithm>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace cli {
namespace {

CLI_API(kernel32, FileTimeToLocalFileTime, BOOL, (const void *, void *))
CLI_API(kernel32, FileTimeToSystemTime, BOOL, (const void *, void *))

struct FindData {
    DWORD attr;
    DWORD ft_create[2], ft_access[2], ft_write[2];
    DWORD size_hi, size_lo, r0, r1;
    WCHAR name[260], alt[14];
    WCHAR pad[8];
};
struct SysTime { WORD y, m, dow, d, hh, mm, ss, ms; };
static const HANDLE BAD_H = (HANDLE)(LONG_PTR)-1;

/* Skip argv[0] in raw command line */
static const char16_t *skip_prog(const WCHAR *cmd)
{
    if (!cmd) return u"";
    const char16_t *p = (const char16_t *)cmd;
    while (*p == u' ' || *p == u'\t') p++;
    if (*p == u'"') {
        p++;
        while (*p && *p != u'"') p++;
        if (*p == u'"') p++;
    } else {
        while (*p && *p != u' ' && *p != u'\t') p++;
    }
    return p;
}

static ws full_path(const ws &p)
{
    WCHAR buf[1024];
    DWORD n = GetFullPathNameW_()(W(p), 1024, buf, nullptr);
    if (!n) return p;
    if (n < 1024) return ws((const char16_t *)buf, n);
    ws dyn;
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(dyn, n)) return p;
        DWORD n2 = GetFullPathNameW_()(W(p), n, (WCHAR *)&dyn[0], nullptr);
        if (!n2) return p;
        if (n2 < n) { dyn.resize(n2); return dyn; }
        n = n2;
    }
    return p;
}

static bool write_bytes_raw(HANDLE h, const char *data, size_t len)
{
    if (!h || h == BAD_H || !len) return true;
    size_t off = 0;
    while (off < len) {
        DWORD chunk = (DWORD)std::min<size_t>(len - off, 65536);
        DWORD nw = 0;
        if (!tt_file_write_host(h, data + off, chunk, &nw, nullptr) || !nw) return false;
        off += nw;
    }
    return true;
}

static bool read_all_handle(HANDLE h, std::string &buf)
{
    buf.clear();
    if (!h || h == BAD_H) return false;
    char tmp[2048];
    for (;;) {
        DWORD nr = 0;
        if (!ReadFile_()(h, tmp, sizeof tmp, &nr, nullptr) || !nr) break;
        buf.append(tmp, nr);
    }
    return true;
}

/* =========================================================================
 * xcopy.exe
 * ========================================================================= */

struct XcopyOpt {
    bool sub = false, empty = false, assume_dir = false, yes = true, prompt_ow = false;
    bool date_newer = false, has_date = false;
    WORD dy = 0, dm = 0, dd = 0;
    bool full_names = false, hidden = false, keep_attr = false, list_only = false;
    bool quiet = false, overwrite_ro = false, tree_only = false, update_only = false;
    bool wait_key = false, cont_err = false, archive_only = false, clear_archive = false;
    std::vector<ws> excludes;
};

static bool parse_xcopy_date(const ws &s, WORD &mo, WORD &dy, WORD &yr)
{
    /* Windows xcopy /D:m-d-y (US month-day-year) */
    std::vector<int> nums;
    int cur = -1;
    for (char16_t c : s) {
        if (c >= u'0' && c <= u'9') {
            if (cur < 0) cur = 0;
            cur = cur * 10 + (int)(c - u'0');
            if (cur > 99999) return false;
        } else if (c == u'-' || c == u'/') {
            if (cur < 0) return false;
            nums.push_back(cur);
            cur = -1;
        } else {
            return false;
        }
    }
    if (cur >= 0) nums.push_back(cur);
    if (nums.size() != 3) return false;
    int m = nums[0], d = nums[1], y = nums[2];
    if (y < 100) y += (y >= 80 ? 1900 : 2000);
    if (m < 1 || m > 12 || d < 1 || y < 1601 || y > 9999) return false;
    static const int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int lim = mdays[m - 1];
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) lim = 29;
    if (d > lim) return false;
    mo = (WORD)m; dy = (WORD)d; yr = (WORD)y;
    return true;
}

static bool load_excludes(const ws &spec, std::vector<ws> &out_ex)
{
    size_t pos = 0;
    while (pos <= spec.size()) {
        size_t plus = spec.find(u'+', pos);
        ws fn = spec.substr(pos, plus == ws::npos ? ws::npos : plus - pos);
        if (fn.empty()) return false;
        ws text;
        if (!read_text_file(fn, text)) return false;
        size_t l = 0;
        while (l < text.size()) {
            size_t nl = text.find(u'\n', l);
            ws line = text.substr(l, nl == ws::npos ? ws::npos : nl - l);
            if (!line.empty() && line.back() == u'\r') line.pop_back();
            if (!line.empty()) out_ex.push_back(upper(line));
            if (nl == ws::npos) break;
            l = nl + 1;
        }
        if (plus == ws::npos) break;
        pos = plus + 1;
    }
    return true;
}

static bool is_excluded(const ws &path, const std::vector<ws> &excludes)
{
    if (excludes.empty()) return false;
    ws up = upper(path);
    for (const ws &ex : excludes)
        if (!ex.empty() && up.find(ex) != ws::npos) return true;
    return false;
}

static bool ensure_dir_recursive(const ws &dir)
{
    if (dir.empty()) return false;
    ws d = dir;
    while (d.size() > 3 && (d.back() == u'\\' || d.back() == u'/')) d.pop_back();
    DWORD a = GetFileAttributesW_()(W(d));
    if (a != 0xFFFFFFFFu) return (a & 0x10u) != 0;
    size_t slash = d.find_last_of(u"\\/");
    if (slash != ws::npos && slash > 0 && !(slash == 2 && d[1] == u':')) {
        if (!ensure_dir_recursive(d.substr(0, slash))) return false;
    }
    return CreateDirectoryW_()(W(d), nullptr) != FALSE || GetLastError_()() == 183 /* ERROR_ALREADY_EXISTS */;
}

static bool file_passes_date(const FindData &fd, const XcopyOpt &opt, const ws &dst_path)
{
    if (opt.has_date) {
        DWORD lft[2] = {};
        SysTime st = {};
        if (!FileTimeToLocalFileTime_()(fd.ft_write, lft) || !FileTimeToSystemTime_()(lft, &st)) return true;
        if (st.y != opt.dy) return st.y > opt.dy;
        if (st.m != opt.dm) return st.m > opt.dm;
        return st.d >= opt.dd;
    }
    if (opt.date_newer) {
        FindData dfd;
        HANDLE h = FindFirstFileW_()(W(dst_path), &dfd);
        if (h == BAD_H) return true;
        FindClose_()(h);
        uint64_t sft = ((uint64_t)fd.ft_write[1] << 32) | fd.ft_write[0];
        uint64_t dft = ((uint64_t)dfd.ft_write[1] << 32) | dfd.ft_write[0];
        return sft > dft;
    }
    return true;
}

static bool is_cyclic_dir(const ws &src_dir, const ws &dst_dir)
{
    ws s = upper(full_path(src_dir.empty() ? ws(u".") : src_dir));
    ws d = upper(full_path(dst_dir.empty() ? ws(u".") : dst_dir));
    if (!s.empty() && s.back() != u'\\' && s.back() != u'/') s += u'\\';
    if (!d.empty() && d.back() != u'\\' && d.back() != u'/') d += u'\\';
    return d.size() >= s.size() && d.compare(0, s.size(), s) == 0;
}

static int xcopy_one_file(const ws &src, const ws &dst, const FindData &fd, const XcopyOpt &opt, int &copied)
{
    ws fsrc = full_path(src), fdst = full_path(dst);
    if (ieq(fsrc, fdst)) {
        out(u"File cannot be copied onto itself\n");
        return 4;
    }
    if (is_excluded(src, opt.excludes)) return 0;
    if (!opt.hidden && (fd.attr & 0x06u)) return 0; /* HIDDEN | SYSTEM */
    if ((opt.archive_only || opt.clear_archive) && !(fd.attr & 0x20u)) return 0;
    if (opt.update_only && GetFileAttributesW_()(W(dst)) == 0xFFFFFFFFu) return 0;
    if (!file_passes_date(fd, opt, dst)) return 0;
    if (opt.tree_only) {
        if (!opt.list_only) {
            size_t sl = dst.find_last_of(u"\\/");
            if (sl != ws::npos) ensure_dir_recursive(dst.substr(0, sl));
        }
        return 0;
    }

    if (!opt.quiet) {
        if (opt.full_names) out(fsrc + u" -> " + fdst + u"\n");
        else out(src + u"\n");
    }
    if (opt.list_only) {
        copied++;
        return 0;
    }
    size_t sl = dst.find_last_of(u"\\/");
    if (sl != ws::npos) ensure_dir_recursive(dst.substr(0, sl));
    DWORD dattr = GetFileAttributesW_()(W(dst));
    if (dattr != 0xFFFFFFFFu && (dattr & 0x01u)) {
        if (!opt.overwrite_ro) {
            out(u"Access denied\n");
            return opt.cont_err ? 0 : 5;
        }
        SetFileAttributesW_()(W(dst), dattr & ~0x01u);
    }
    if (!tt_copy_file_over(W(src), W(dst), FALSE)) {   /* (whether Windows' xcopy goes over a hidden file is not recorded: FAR-6) */
        out(u"Sharing violation or write error - " + dst + u"\n");
        return opt.cont_err ? 0 : 5;
    }
    DWORD nattr = fd.attr & 0x27u; /* R|H|S|A */
    if (!opt.keep_attr) nattr &= ~0x01u; /* strip READONLY unless /K */
    SetFileAttributesW_()(W(dst), nattr ? nattr : 0x80u /* FILE_ATTRIBUTE_NORMAL */);
    if (opt.clear_archive) SetFileAttributesW_()(W(src), (fd.attr & ~0x20u) ? (fd.attr & ~0x20u) : 0x80u);
    copied++;
    return 0;
}

/* after a FindFirstFile that failed or the last FindNextFile: is there more in dir than was listed (bug: files were missing, and the exit code was 0) */
static bool list_broke_off(const ws &dir)
{
    const DWORD e = GetLastError_()();
    if (!tt_find_broke_off(e)) return false;
    out(u"File read error - " + dir + u"\n");
    return true;
}
static void copied_line(int copied) { out(num((unsigned long long)copied) + u" File(s) copied\n"); }   /* (with /Q too: q1440.prog.xcopy_*) */
static int xcopy_walk(const ws &root_src, const ws &pat, const ws &root_dst, const XcopyOpt &opt,
                      int &copied, bool &any_found)
{
    struct Frame { ws src_dir, dst_dir; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) { out(u"Insufficient memory\n"); return 4; }
    stack.push_back({ root_src, root_dst });
    while (!stack.empty()) {
        Frame cur = std::move(stack.back());
        stack.pop_back();
        const ws &src_dir = cur.src_dir, &dst_dir = cur.dst_dir;
        if (!opt.list_only && list_denied(src_dir)) {   /* Win11 26100: q1440.prog.xcopy_*: /S leaves it out, /E ends there, /E /C goes on */
            if (!opt.empty) continue;
            out(u"Access denied\nUnable to create directory - " + dst_dir.substr(0, dst_dir.size() - 1) + u"\n");
            if (opt.cont_err) continue;
            copied_line(copied);
            return 4;
        }
        if (opt.empty && !opt.list_only) ensure_dir_recursive(dst_dir);
        FindData fd;
        HANDLE h = FindFirstFileW_()(W(src_dir + pat), &fd);
        if (h != BAD_H) {
            do {
                ws name((const char16_t *)fd.name);
                if (!tt_is_safe_win_child_name(name)) continue;
                if (fd.attr & 0x10u) continue;
                any_found = true;
                int rc = xcopy_one_file(src_dir + name, dst_dir + name, fd, opt, copied);
                if (rc) { FindClose_()(h); return rc; }
            } while (FindNextFileW_()(h, &fd));
        }
        if (!(opt.list_only && GetLastError_()() == 5 /* /L goes on */) && list_broke_off(src_dir) && !opt.cont_err) { if (h != BAD_H) FindClose_()(h); return 5; }
        if (h != BAD_H) FindClose_()(h);
        if (!opt.sub && !opt.empty) continue;
        h = FindFirstFileW_()(W(src_dir + u"*"), &fd);
        if (h == BAD_H) continue;   /* told above */
        std::vector<ws> subs;
        do {
            ws name((const char16_t *)fd.name);
            if (!tt_is_safe_win_child_name(name)) continue;
            if (!(fd.attr & 0x10u) || (fd.attr & 0x400u)) continue; /* skip non-dir and reparse */
            if (!opt.hidden && (fd.attr & 0x06u)) continue;
            if (!tt::try_vec_grow(subs, subs.size() + 1)) { FindClose_()(h); out(u"Insufficient memory\n"); return 4; }
            subs.push_back(std::move(name));
        } while (FindNextFileW_()(h, &fd));
        FindClose_()(h);
        if (!tt::try_vec_grow(stack, stack.size() + subs.size())) { out(u"Insufficient memory\n"); return 4; }
        for (size_t i = subs.size(); i-- > 0;) {
            ws ssub = src_dir + subs[i] + u"\\", dsub = dst_dir + subs[i] + u"\\";
            if (is_cyclic_dir(ssub, dsub)) {
                out(u"Cannot perform a cyclic copy\n");
                return 4;
            }
            stack.push_back({ std::move(ssub), std::move(dsub) });
        }
    }
    return 0;
}

static int xcopy_main()
{
    const char16_t *p = skip_prog(GetCommandLineW_()());
    XcopyOpt opt;
    std::vector<ws> pos;
    bool help = false;

    auto parse_switches = [&](const char16_t *&q) -> int {
        while (*q && *q != u' ' && *q != u'\t') {
            if (*q == u'/') { q++; continue; }
            if (*q == u'"') return 4; /* quoted switch is invalid on Win11 */
            if (*q == u'?') { help = true; q++; continue; }
            if (*q == u'-') {
                q++;
                if (uc(*q) == u'Y') { opt.yes = false; opt.prompt_ow = true; q++; continue; }
                return 4;
            }
            /* Check multi-char switches starting here */
            if (istarts(ws(q, std::min<size_t>(8, std::char_traits<char16_t>::length(q))), u"EXCLUDE:")) {
                q += 8;
                ws val;
                while (*q && *q != u' ' && *q != u'\t' && *q != u'/') {
                    if (*q == u'"') {
                        q++;
                        while (*q && *q != u'"') val += *q++;
                        if (*q == u'"') q++;
                    } else val += *q++;
                }
                if (val.empty() || !load_excludes(val, opt.excludes)) return 4;
                continue;
            }
            if (istarts(ws(q, std::min<size_t>(4, std::char_traits<char16_t>::length(q))), u"COPY")) {
                q += 4;
                if (*q == u':') { q++; while (*q && *q != u' ' && *q != u'\t' && *q != u'/') q++; }
                continue;
            }
            char16_t c = uc(*q++);
            switch (c) {
            case u'S': opt.sub = true; break;
            case u'E': opt.empty = true; opt.sub = true; break;
            case u'I': opt.assume_dir = true; break;
            case u'Y': opt.yes = true; opt.prompt_ow = false; break;
            case u'F': opt.full_names = true; break;
            case u'H': opt.hidden = true; break;
            case u'K': opt.keep_attr = true; break;
            case u'L': opt.list_only = true; break;
            case u'Q': opt.quiet = true; break;
            case u'R': opt.overwrite_ro = true; break;
            case u'T': opt.tree_only = true; opt.sub = true; break;
            case u'U': opt.update_only = true; break;
            case u'W': opt.wait_key = true; break;
            case u'C': opt.cont_err = true; break;
            case u'A': opt.archive_only = true; break;
            case u'M': opt.clear_archive = true; break;
            case u'D':
                if (*q == u':') {
                    q++;
                    ws ds;
                    while (*q && *q != u' ' && *q != u'\t' && *q != u'/') ds += *q++;
                    if (!parse_xcopy_date(ds, opt.dm, opt.dd, opt.dy)) return 4;
                    opt.has_date = true;
                } else {
                    opt.date_newer = true;
                }
                break;
            case u'V': case u'N': case u'O': case u'X': case u'B': case u'J': case u'G': case u'Z': case u'P':
                break;
            default:
                return 4;
            }
        }
        return 0;
    };

    while (*p) {
        while (*p == u' ' || *p == u'\t') p++;
        if (!*p) break;
        if (*p == u'/') {
            int rc = parse_switches(p);
            if (rc) { out(u"Invalid parameter\n"); return rc; }
            continue;
        }
        ws arg;
        while (*p && *p != u' ' && *p != u'\t') {
            if (*p == u'"') {
                p++;
                while (*p && *p != u'"') arg += *p++;
                if (*p == u'"') p++;
            } else if (*p == u'/') {
                /* Switch glued directly after path, e.g. xcopytest2\/D/S/E */
                break;
            } else {
                arg += *p++;
            }
        }
        if (!arg.empty()) pos.push_back(arg);
        if (*p == u'/') {
            int rc = parse_switches(p);
            if (rc) { out(u"Invalid parameter\n"); return rc; }
        }
    }

    if (help) {
        out(u"Copies files and directory trees.\n\nXCOPY source [destination] [/A | /M] [/D[:m-d-y]] [/S [/E]] [/V] [/W]\n"
            u"                           [/C] [/I] [/Q] [/F] [/L] [/H] [/R] [/T] [/U] [/K] [/Y | /-Y]\n");
        return 0;
    }
    if (pos.empty() || pos.size() > 2) {
        out(u"Invalid number of parameters\n");
        return 4;
    }
    ws src = pos[0];
    ws dst = pos.size() >= 2 ? pos[1] : ws(u".");

    DWORD sattr = GetFileAttributesW_()(W(src));
    bool src_has_wc = src.find_first_of(u"*?") != ws::npos;
    bool src_is_dir = (!src_has_wc && sattr != 0xFFFFFFFFu && (sattr & 0x10u));

    int copied = 0;
    bool any_found = false;

    if (src_is_dir) {
        ws sdir = src;
        if (sdir.back() != u'\\' && sdir.back() != u'/') sdir += u'\\';
        ws ddir = dst;
        if (ddir.back() != u'\\' && ddir.back() != u'/') ddir += u'\\';
        if ((opt.sub || opt.empty) && is_cyclic_dir(sdir, ddir)) {
            out(u"Cannot perform a cyclic copy\n");
            return 4;
        }
        int rc = xcopy_walk(sdir, u"*", ddir, opt, copied, any_found);
        if (rc) return rc;
        if (!opt.list_only && list_denied(sdir)) out(u"File not found - *.*\n");
        copied_line(copied);
        return 0;
    }

    /* Split src into directory + pattern */
    ws sdir, pat;
    size_t cut = src.find_last_of(u"\\/");
    if (cut == ws::npos) {
        if (src.size() >= 2 && src[1] == u':') { sdir = src.substr(0, 2); pat = src.substr(2); }
        else { sdir = u""; pat = src; }
    } else {
        sdir = src.substr(0, cut + 1);
        pat = src.substr(cut + 1);
    }
    if (pat.empty()) pat = u"*";

    DWORD dattr = GetFileAttributesW_()(W(dst));
    bool dst_ends_sep = !dst.empty() && (dst.back() == u'\\' || dst.back() == u'/');
    bool dst_is_dir = dst_ends_sep || (dattr != 0xFFFFFFFFu && (dattr & 0x10u)) ||
                      (opt.assume_dir && (src_has_wc || opt.sub || opt.empty)) || opt.sub || opt.empty;

    if (!src_has_wc && !opt.sub && !opt.empty) {
        FindData fd;
        HANDLE h = FindFirstFileW_()(W(src), &fd);
        if (h == BAD_H) {
            out(u"File not found - " + pat + u"\n0 File(s) copied\n");
            return 1;
        }
        FindClose_()(h);
        ws target = dst;
        if (dst_is_dir) {
            if (!dst_ends_sep) target += u'\\';
            target += ws((const char16_t *)fd.name);
        }
        int rc = xcopy_one_file(src, target, fd, opt, copied);
        if (rc) return rc;
        copied_line(copied);
        return 0;
    }

    ws ddir = dst;
    if (!dst_ends_sep) ddir += u'\\';
    if ((opt.sub || opt.empty) && is_cyclic_dir(sdir, ddir)) {
        out(u"Cannot perform a cyclic copy\n");
        return 4;
    }
    if (!opt.list_only && list_denied(sdir)) {
        if (opt.empty) ensure_dir_recursive(ddir);
        out(u"Access is denied.\r\r\n");   /* (the system's text, through a text-mode stream) */
        return 5;
    }
    int rc = xcopy_walk(sdir, pat, ddir, opt, copied, any_found);
    if (rc) return rc;
    if (!any_found && !opt.empty) {
        out(u"File not found - " + pat + u"\n0 File(s) copied\n");
        return 1;
    }
    copied_line(copied);
    return 0;
}

/* =========================================================================
 * find.exe
 * ========================================================================= */

static bool decode_find_input(const std::string &raw, ws &text)
{
    text.clear();
    if (raw.empty()) return true;
    /* UTF-16LE with BOM only (matches Windows find.exe) */
    if (raw.size() >= 2 && (uint8_t)raw[0] == 0xFF && (uint8_t)raw[1] == 0xFE) {
        size_t n = (raw.size() - 2) / 2;
        text.resize(n);
        for (size_t i = 0; i < n; i++)
            text[i] = (char16_t)((uint8_t)raw[2 + i * 2] | ((uint16_t)(uint8_t)raw[3 + i * 2] << 8));
        return true;
    }
    UINT cp = GetConsoleCP_()();
    if (raw.size() > (size_t)0x7FFFFFFF) return false;
    int need = MultiByteToWideChar_()(cp, 0, raw.data(), (int)raw.size(), nullptr, 0);
    if (need <= 0) return true;
    text.resize((size_t)need);
    MultiByteToWideChar_()(cp, 0, raw.data(), (int)raw.size(), (WCHAR *)&text[0], need);
    return true;
}

static bool find_substr_w(const ws &hay, const ws &needle, bool nocase)
{
    if (needle.empty()) return false;
    if (needle.size() > hay.size()) return false;
    if (!nocase) return hay.find(needle) != ws::npos;
    for (size_t i = 0; i + needle.size() <= hay.size(); i++) {
        size_t j = 0;
        while (j < needle.size() && lc(hay[i + j]) == lc(needle[j])) j++;
        if (j == needle.size()) return true;
    }
    return false;
}

static int find_main()
{
    const char16_t *p = skip_prog(GetCommandLineW_()());
    bool inv = false, count_only = false, line_num = false, nocase = false, help = false;
    bool have_needle = false;
    ws needle;
    std::vector<ws> files;

    while (*p) {
        while (*p == u' ' || *p == u'\t') p++;
        if (!*p) break;
        if (*p == u'/') {
            p++;
            ws sw;
            while (*p && *p != u' ' && *p != u'\t' && *p != u'/') sw += *p++;
            ws usw = upper(sw);
            if (usw == u"V") inv = true;
            else if (usw == u"C") count_only = true;
            else if (usw == u"N") line_num = true;
            else if (usw == u"I") nocase = true;
            else if (usw == u"OFF" || usw == u"OFFLINE") {}
            else if (usw == u"?") help = true;
            else {
                out(u"FIND: Invalid switch\n");
                return 2;
            }
            continue;
        }
        if (!have_needle) {
            if (*p != u'"') {
                out(u"FIND: Parameter format not correct\n");
                return 2;
            }
            p++;
            bool closed = false;
            while (*p) {
                if (*p == u'"') {
                    if (p[1] == u'"') { needle += u'"'; p += 2; continue; }
                    closed = true;
                    p++;
                    break;
                }
                needle += *p++;
            }
            if (!closed) {
                out(u"FIND: Parameter format not correct\n");
                return 2;
            }
            have_needle = true;
            continue;
        }
        ws fn;
        if (*p == u'"') {
            p++;
            while (*p && *p != u'"') fn += *p++;
            if (*p == u'"') p++;
        } else {
            while (*p && *p != u' ' && *p != u'\t') fn += *p++;
        }
        if (!fn.empty()) files.push_back(fn);
    }

    if (help) {
        out(u"Searches for a text string in a file or files.\n\nFIND [/V] [/C] [/N] [/I] [/OFF[LINE]] \"string\" [[drive:][path]filename[ ...]]\n");
        return 0;
    }
    if (!have_needle) {
        out(u"FIND: Parameter format not correct\n");
        return 2;
    }

    /* Newline inside needle can never match any single line */
    bool needle_has_nl = needle.find(u'\n') != ws::npos || needle.find(u'\r') != ws::npos;
    bool any_match = false;

    auto search_stream = [&](const std::string &raw, const ws *header_name) {
        ws text;
        decode_find_input(raw, text);
        unsigned long long matches = 0;
        unsigned long long lno = 0;
        if (header_name && !count_only) out(u"\n---------- " + *header_name + u"\n");
        size_t pos = 0;
        while (pos < text.size()) {
            size_t nl = text.find(u'\n', pos);
            size_t end = (nl == ws::npos) ? text.size() : nl;
            /* Strip only \r immediately before \n (keep lone \r inside line) */
            if (nl != ws::npos && end > pos && text[end - 1] == u'\r') end--;
            ws line = text.substr(pos, end - pos);
            lno++;
            bool m = !needle_has_nl && find_substr_w(line, needle, nocase);
            if (inv) m = !m;
            if (m) {
                matches++;
                any_match = true;
                if (!count_only) {
                    ws prefix = line_num ? (u"[" + num(lno) + u"]") : ws();
                    /* Write raw line + \r\n without doubling embedded \r */
                    ws out_line = prefix + line + u"\r\n";
                    write_to(GetStdHandle_()((DWORD)-11), out_line, true);
                }
            }
            if (nl == ws::npos) break;
            pos = nl + 1;
        }
        if (count_only) {
            if (header_name) out(u"\n---------- " + *header_name + u": " + num(matches) + u"\n");
            else out(num(matches) + u"\n");
        }
    };

    if (files.empty()) {
        std::string raw;
        read_all_handle(GetStdHandle_()((DWORD)-10), raw);
        search_stream(raw, nullptr);
    } else {
        for (const ws &spec : files) {
            /* Expand wildcards if present */
            std::vector<ws> expanded;
            if (spec.find_first_of(u"*?") != ws::npos) {
                size_t cut = spec.find_last_of(u"\\/");
                ws dir = (cut == ws::npos) ? ws() : spec.substr(0, cut + 1);
                FindData fd;
                HANDLE hf = FindFirstFileW_()(W(spec), &fd);
                if (hf != BAD_H) {
                    do {
                        ws n((const char16_t *)fd.name);
                        if (!(fd.attr & 0x10u)) expanded.push_back(dir + n);
                    } while (FindNextFileW_()(hf, &fd));
                    FindClose_()(hf);
                }
            } else {
                expanded.push_back(spec);
            }
            if (expanded.empty()) {
                out(u"File not found - " + upper(spec) + u"\n");
                continue;
            }
            for (const ws &fn : expanded) {
                HANDLE fh = CreateFileW_()(W(fn), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */,
                                           nullptr, 3 /* OPEN_EXISTING */, 0x80u, nullptr);
                if (fh == BAD_H) {
                    out(u"File not found - " + upper(fn) + u"\n");
                    continue;
                }
                std::string raw;
                read_all_handle(fh, raw);
                CloseHandle_()(fh);
                ws up = upper(fn);
                search_stream(raw, &up);
            }
        }
    }
    return any_match ? 0 : 1;
}

/* =========================================================================
 * findstr.exe
 * ========================================================================= */

struct FsAtom {
    enum Kind { LITERAL, ANY, CLASS, BOW, EOW, BOL, EOL } kind = LITERAL;
    unsigned char ch = 0;
    bool neg = false;
    bool star = false;
    bool cls[256] = {};
};

static inline unsigned char fs_fold(unsigned char c, bool nocase)
{
    return (nocase && c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32) : c;
}
static inline bool fs_isword(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

static std::vector<FsAtom> fs_compile(const std::string &pat, bool nocase)
{
    std::vector<FsAtom> out;
    size_t i = 0, n = pat.size();
    while (i < n) {
        FsAtom a;
        if (pat[i] == '^' && i == 0) {
            a.kind = FsAtom::BOL;
            i++;
        } else if (pat[i] == '$' && i + 1 == n) {
            a.kind = FsAtom::EOL;
            i++;
        } else if (pat[i] == '\\' && i + 1 < n) {
            char c = pat[i + 1];
            i += 2;
            if (c == '<') a.kind = FsAtom::BOW;
            else if (c == '>') a.kind = FsAtom::EOW;
            else { a.kind = FsAtom::LITERAL; a.ch = fs_fold((unsigned char)c, nocase); }
        } else if (pat[i] == '.') {
            a.kind = FsAtom::ANY;
            i++;
        } else if (pat[i] == '[') {
            a.kind = FsAtom::CLASS;
            i++;
            if (i < n && pat[i] == '^') { a.neg = true; i++; }
            bool first = true;
            while (i < n && (first || pat[i] != ']')) {
                first = false;
                unsigned char lo = (unsigned char)pat[i++];
                if (lo == '\\' && i < n) lo = (unsigned char)pat[i++];
                if (i + 1 < n && pat[i] == '-' && pat[i + 1] != ']') {
                    i++;
                    unsigned char hi = (unsigned char)pat[i++];
                    if (hi == '\\' && i < n) hi = (unsigned char)pat[i++];
                    if (lo <= hi) {
                        for (int k = lo; k <= hi; k++) a.cls[fs_fold((unsigned char)k, nocase)] = true;
                    }
                } else {
                    a.cls[fs_fold(lo, nocase)] = true;
                }
            }
            if (i < n && pat[i] == ']') i++;
        } else {
            a.kind = FsAtom::LITERAL;
            a.ch = fs_fold((unsigned char)pat[i++], nocase);
        }
        if (i < n && pat[i] == '*' && (a.kind == FsAtom::LITERAL || a.kind == FsAtom::ANY || a.kind == FsAtom::CLASS)) {
            a.star = true;
            i++;
        }
        out.push_back(a);
    }
    return out;
}

static bool fs_atom_matches_char(const FsAtom &a, unsigned char c, bool nocase)
{
    unsigned char fc = fs_fold(c, nocase);
    if (a.kind == FsAtom::LITERAL) return fc == a.ch;
    if (a.kind == FsAtom::ANY) return c != '\r' && c != '\n';
    if (a.kind == FsAtom::CLASS) return a.neg ? !a.cls[fc] : a.cls[fc];
    return false;
}

struct FsCompiled {
    std::string raw;
    std::vector<FsAtom> atoms;
};

/* Iterative Thompson NFA over atoms[0..m-1]: O(len * m) worst-case, zero recursion */
static bool fs_nfa_match(const std::vector<FsAtom> &atoms, const char *s, size_t len,
                         bool has_eol, bool nocase, bool anchored, bool must_end)
{
    const size_t m = atoms.size();
    std::vector<uint8_t> cur(m + 1, 0), nxt(m + 1, 0);

    auto eps_close = [&](size_t pos) {
        for (size_t q = 0; q < m; q++) {
            if (!cur[q]) continue;
            const FsAtom &a = atoms[q];
            if (a.star) {
                cur[q + 1] = 1;
            } else if (a.kind == FsAtom::BOL) {
                if (pos == 0) cur[q + 1] = 1;
            } else if (a.kind == FsAtom::EOL) {
                if (has_eol && pos == len) cur[q + 1] = 1;
            } else if (a.kind == FsAtom::BOW) {
                bool prev_w = pos > 0 && fs_isword((unsigned char)s[pos - 1]);
                bool cur_w = pos < len && fs_isword((unsigned char)s[pos]);
                if (!prev_w && cur_w) cur[q + 1] = 1;
            } else if (a.kind == FsAtom::EOW) {
                bool prev_w = pos > 0 && fs_isword((unsigned char)s[pos - 1]);
                bool cur_w = pos < len && fs_isword((unsigned char)s[pos]);
                if (prev_w && !cur_w) cur[q + 1] = 1;
            }
        }
    };

    for (size_t pos = 0; pos <= len; pos++) {
        if (!anchored || pos == 0) cur[0] = 1;
        eps_close(pos);
        if (cur[m] && (!must_end || pos == len)) return true;
        if (pos == len) break;
        memset(nxt.data(), 0, m + 1);
        unsigned char c = (unsigned char)s[pos];
        bool any_active = false;
        for (size_t q = 0; q < m; q++) {
            if (!cur[q]) continue;
            const FsAtom &a = atoms[q];
            if (a.kind == FsAtom::LITERAL || a.kind == FsAtom::ANY || a.kind == FsAtom::CLASS) {
                if (fs_atom_matches_char(a, c, nocase)) {
                    if (a.star) nxt[q] = 1;
                    else nxt[q + 1] = 1;
                    any_active = true;
                }
            }
        }
        cur.swap(nxt);
        if (anchored && !any_active) return false;
    }
    return false;
}

static bool fs_match_compiled(const FsCompiled &cp, const char *line, size_t len, bool has_eol,
                              bool regex, bool nocase, bool opt_b, bool opt_e, bool opt_x)
{
    if (!regex) {
        const std::string &pat = cp.raw;
        size_t plen = pat.size();
        if (opt_x) {
            if (len != plen) return false;
            for (size_t i = 0; i < len; i++)
                if (fs_fold((unsigned char)line[i], nocase) != fs_fold((unsigned char)pat[i], nocase)) return false;
            return true;
        }
        if (plen > len) return false;
        size_t start_lo = opt_e ? (len - plen) : 0;
        size_t start_hi = opt_b ? 0 : (len - plen);
        if (start_lo > start_hi) return false;
        for (size_t i = start_lo; i <= start_hi; i++) {
            size_t j = 0;
            while (j < plen && fs_fold((unsigned char)line[i + j], nocase) == fs_fold((unsigned char)pat[j], nocase)) j++;
            if (j == plen) return true;
        }
        return false;
    }
    bool must_end = opt_e || opt_x;
    bool anchored = opt_b || opt_x || (!cp.atoms.empty() && cp.atoms[0].kind == FsAtom::BOL);
    return fs_nfa_match(cp.atoms, line, len, has_eol, nocase, anchored, must_end);
}

static int findstr_main()
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW_()(GetCommandLineW_()(), &argc);
    if (!argv) return 2;
    std::vector<ws> args;
    for (int i = 1; i < argc; i++) args.emplace_back((const char16_t *)argv[i]);
    LocalFree_()(argv);

    if (args.empty()) {
        err(u"FINDSTR: Bad command line\n");
        return 2;
    }

    bool opt_b = false, opt_e = false, opt_l = false, opt_r = false, opt_s = false;
    bool opt_i = false, opt_x = false, opt_v = false, opt_n = false, opt_m = false;
    bool opt_o = false, opt_p = false, help = false;
    bool explicit_strings = false;
    std::vector<std::string> patterns;
    std::vector<ws> files;
    std::vector<ws> search_dirs;

    auto add_file_patterns = [&](const ws &fn) -> bool {
        ws text;
        if (!read_text_file(fn, text)) return false;
        std::string u8 = to_u8(text);
        size_t p = 0;
        while (p < u8.size()) {
            size_t nl = u8.find('\n', p);
            std::string l = u8.substr(p, nl == std::string::npos ? std::string::npos : nl - p);
            if (!l.empty() && l.back() == '\r') l.pop_back();
            if (!l.empty()) patterns.push_back(l);
            if (nl == std::string::npos) break;
            p = nl + 1;
        }
        return true;
    };

    size_t idx = 0;
    while (idx < args.size()) {
        const ws &a = args[idx];
        if (a.size() >= 2 && (a[0] == u'/' || a[0] == u'-')) {
            ws rest = a.substr(1);
            ws urest = upper(rest);
            if (rest == u"?") { help = true; idx++; continue; }
            if (urest == u"OFF" || urest == u"OFFLINE") { idx++; continue; }
            if (istarts(rest, u"C:")) {
                patterns.push_back(to_u8(rest.substr(2)));
                explicit_strings = true;
                idx++;
                continue;
            }
            if (istarts(rest, u"G:")) {
                if (!add_file_patterns(rest.substr(2))) { err(u"FINDSTR: Cannot read strings from " + rest.substr(2) + u"\n"); return 2; }
                explicit_strings = true;
                idx++;
                continue;
            }
            if (istarts(rest, u"F:")) {
                ws text;
                if (!read_text_file(rest.substr(2), text)) { err(u"FINDSTR: Cannot read file list " + rest.substr(2) + u"\n"); return 2; }
                size_t p = 0;
                while (p < text.size()) {
                    size_t nl = text.find(u'\n', p);
                    ws l = text.substr(p, nl == ws::npos ? ws::npos : nl - p);
                    if (!l.empty() && l.back() == u'\r') l.pop_back();
                    if (!l.empty()) files.push_back(l);
                    if (nl == ws::npos) break;
                    p = nl + 1;
                }
                idx++;
                continue;
            }
            if (istarts(rest, u"D:")) {
                ws dl = rest.substr(2);
                size_t p = 0;
                while (p <= dl.size()) {
                    size_t sc = dl.find(u';', p);
                    ws d = dl.substr(p, sc == ws::npos ? ws::npos : sc - p);
                    if (!d.empty()) search_dirs.push_back(d);
                    if (sc == ws::npos) break;
                    p = sc + 1;
                }
                idx++;
                continue;
            }
            if (istarts(rest, u"A:")) { idx++; continue; }
            bool ok_sw = true;
            for (char16_t ch : rest) {
                switch (uc(ch)) {
                case u'B': opt_b = true; break;
                case u'E': opt_e = true; break;
                case u'L': opt_l = true; opt_r = false; break;
                case u'R': opt_r = true; opt_l = false; break;
                case u'S': opt_s = true; break;
                case u'I': opt_i = true; break;
                case u'X': opt_x = true; break;
                case u'V': opt_v = true; break;
                case u'N': opt_n = true; break;
                case u'M': opt_m = true; break;
                case u'O': opt_o = true; break;
                case u'P': opt_p = true; break;
                default: ok_sw = false; break;
                }
            }
            if (ok_sw) { idx++; continue; }
        }
        break;
    }

    if (help) {
        out(u"Searches for strings in files.\n\nFINDSTR [/B] [/E] [/L] [/R] [/S] [/I] [/X] [/V] [/N] [/M] [/O] [/P]\n"
            u"        [/C:string] [/G:file] [/F:file] [/D:dir list] [strings] [[drive:][path]filename[ ...]]\n");
        return 0;
    }

    if (!explicit_strings) {
        if (idx >= args.size()) {
            err(u"FINDSTR: Bad command line\n");
            return 2;
        }
        std::string s = to_u8(args[idx++]);
        size_t p = 0;
        while (p < s.size()) {
            while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) p++;
            if (p >= s.size()) break;
            size_t e = p;
            while (e < s.size() && s[e] != ' ' && s[e] != '\t') e++;
            patterns.push_back(s.substr(p, e - p));
            p = e;
        }
    }
    while (idx < args.size()) files.push_back(args[idx++]);

    if (patterns.empty()) {
        err(u"FINDSTR: Bad command line\n");
        return 2;
    }

    bool use_regex = opt_r || !opt_l;
    std::vector<FsCompiled> compiled;
    compiled.reserve(patterns.size());
    for (const std::string &pat : patterns) {
        FsCompiled c;
        c.raw = pat;
        if (use_regex) c.atoms = fs_compile(pat, opt_i);
        compiled.push_back(std::move(c));
    }

    HANDLE hOut = GetStdHandle_()((DWORD)-11);
    bool any_match = false;

    auto search_buf = [&](const std::string &data, bool is_stdin, const std::string *fname, bool prefix_name) {
        if (opt_p) {
            for (unsigned char c : data) {
                if (c < 32 && c != '\t' && c != '\r' && c != '\n' && c != '\f') return;
            }
        }
        size_t pos = 0, lno = 0;
        while (pos < data.size()) {
            size_t nl = data.find('\n', pos);
            bool has_nl = (nl != std::string::npos);
            size_t line_end = has_nl ? nl : data.size();
            bool has_cr = (line_end > pos && data[line_end - 1] == '\r');
            size_t content_end = has_cr ? (line_end - 1) : line_end;
            lno++;

            bool matched = false;
            for (const FsCompiled &cp : compiled) {
                if (fs_match_compiled(cp, data.data() + pos, content_end - pos, has_nl,
                                      use_regex, opt_i, opt_b, opt_e, opt_x)) {
                    matched = true;
                    break;
                }
            }
            if (opt_v) matched = !matched;
            if (matched) {
                any_match = true;
                if (opt_m) {
                    if (fname) {
                        std::string out_s = *fname + "\r\n";
                        write_bytes_raw(hOut, out_s.data(), out_s.size());
                    }
                    return;
                }
                std::string out_s;
                if (prefix_name && fname) out_s += *fname + ":";
                if (opt_n) { char b[32]; snprintf(b, sizeof b, "%zu:", lno); out_s += b; }
                if (opt_o) { char b[32]; snprintf(b, sizeof b, "%zu:", pos); out_s += b; }
                if (has_nl) {
                    out_s.append(data.data() + pos, (nl + 1) - pos);
                } else {
                    out_s.append(data.data() + pos, data.size() - pos);
                    /* Win11 findstr appends \r\n for unterminated stdin line, keeps exact bytes for file */
                    if (is_stdin) out_s += "\r\n";
                }
                write_bytes_raw(hOut, out_s.data(), out_s.size());
            }
            if (!has_nl) break;
            pos = nl + 1;
        }
    };

    if (files.empty()) {
        std::string data;
        read_all_handle(GetStdHandle_()((DWORD)-10), data);
        search_buf(data, true, nullptr, false);
        return any_match ? 0 : 1;
    }

    /* Collect target files (with wildcard & /S recursion) */
    std::vector<ws> targets;
    auto collect_dir = [&](const ws &root_dir, const ws &pat) -> void {
        std::vector<ws> stack;
        if (!tt::try_vec_grow(stack, 1)) return;
        stack.push_back(root_dir);
        while (!stack.empty()) {
            ws dir = std::move(stack.back());
            stack.pop_back();
            FindData fd;
            HANDLE h = FindFirstFileW_()(W(dir + pat), &fd);
            if (h != BAD_H) {
                do {
                    ws n((const char16_t *)fd.name);
                    if (!tt_is_safe_win_child_name(n)) continue;
                    if (!(fd.attr & 0x10u)) {
                        if (!tt::try_vec_grow(targets, targets.size() + 1)) { FindClose_()(h); return; }
                        targets.push_back(dir + n);
                    }
                } while (FindNextFileW_()(h, &fd));
                FindClose_()(h);
            }
            if (!opt_s) continue;
            h = FindFirstFileW_()(W(dir + u"*"), &fd);
            if (h == BAD_H) continue;
            std::vector<ws> subs;
            do {
                ws n((const char16_t *)fd.name);
                if ((fd.attr & 0x10u) && !(fd.attr & 0x400u) && tt_is_safe_win_child_name(n)) {
                    if (!tt::try_vec_grow(subs, subs.size() + 1)) { FindClose_()(h); return; }
                    subs.push_back(dir + n + u"\\");
                }
            } while (FindNextFileW_()(h, &fd));
            FindClose_()(h);
            if (!subs.empty() && tt::try_vec_grow(stack, stack.size() + subs.size())) {
                for (size_t i = subs.size(); i-- > 0;)
                    stack.push_back(std::move(subs[i]));
            }
        }
    };

    auto add_spec = [&](const ws &base_dir, const ws &spec) {
        if (spec.find_first_of(u"*?") != ws::npos || opt_s) {
            size_t cut = spec.find_last_of(u"\\/");
            ws d = base_dir + (cut == ws::npos ? ws() : spec.substr(0, cut + 1));
            ws pat = (cut == ws::npos) ? spec : spec.substr(cut + 1);
            collect_dir(d, pat);
        } else {
            targets.push_back(base_dir + spec);
        }
    };

    if (search_dirs.empty()) {
        for (const ws &f : files) add_spec(u"", f);
    } else {
        for (const ws &d : search_dirs) {
            ws bd = d;
            if (!bd.empty() && bd.back() != u'\\' && bd.back() != u'/') bd += u'\\';
            for (const ws &f : files) add_spec(bd, f);
        }
    }

    bool prefix_name = opt_s || targets.size() > 1 || files.size() > 1;
    for (const ws &fn : targets) {
        HANDLE fh = CreateFileW_()(W(fn), 0x80000000u, 3 /* SHARE_READ|WRITE */, nullptr, 3, 0x80u, nullptr);
        if (fh == BAD_H) {
            err(u"FINDSTR: Cannot open " + fn + u"\n");
            continue;
        }
        std::string data;
        read_all_handle(fh, data);
        CloseHandle_()(fh);
        std::string fn8 = to_u8(fn);
        search_buf(data, false, &fn8, prefix_name);
    }
    return any_match ? 0 : 1;
}

/* =========================================================================
 * fc.exe
 * ========================================================================= */

struct FcOpt {
    bool abbrev = false, binary = false, nocase = false, ascii = false;
    bool line_num = false, no_tabs = false, unicode = false, compress_ws = false;
    int max_buf = 100, resync = 2;
};

static std::string fc_expand_tabs(const std::string &s)
{
    std::string r;
    r.reserve(s.size());
    size_t col = 0;
    for (char c : s) {
        if (c == '\t') {
            size_t sp = 8 - (col % 8);
            r.append(sp, ' ');
            col += sp;
        } else {
            r.push_back(c);
            col++;
        }
    }
    return r;
}

static std::string fc_norm_cmp(const std::string &s, const FcOpt &opt)
{
    std::string r = opt.no_tabs ? s : fc_expand_tabs(s);
    if (opt.compress_ws) {
        std::string w;
        size_t i = 0, n = r.size();
        while (i < n && (r[i] == ' ' || r[i] == '\t')) i++;
        while (n > i && (r[n - 1] == ' ' || r[n - 1] == '\t')) n--;
        bool in_sp = false;
        for (; i < n; i++) {
            if (r[i] == ' ' || r[i] == '\t') {
                if (!in_sp) { w.push_back(' '); in_sp = true; }
            } else {
                w.push_back(r[i]);
                in_sp = false;
            }
        }
        r = std::move(w);
    }
    if (opt.nocase) {
        for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    }
    return r;
}

static std::vector<std::string> fc_split_lines(const std::string &raw, const FcOpt &opt)
{
    std::string text;
    if (opt.unicode) {
        size_t off = (raw.size() >= 2 && (uint8_t)raw[0] == 0xFF && (uint8_t)raw[1] == 0xFE) ? 2 : 0;
        ws w;
        for (size_t i = off; i + 1 < raw.size(); i += 2)
            w.push_back((char16_t)((uint8_t)raw[i] | ((uint16_t)(uint8_t)raw[i + 1] << 8)));
        text = to_u8(w);
    } else {
        text = raw;
    }
    std::vector<std::string> lines;
    size_t p = 0;
    while (p < text.size()) {
        size_t nl = text.find('\n', p);
        size_t e = (nl == std::string::npos) ? text.size() : nl;
        if (e > p && text[e - 1] == '\r') e--;
        lines.push_back(text.substr(p, e - p));
        if (nl == std::string::npos) break;
        p = nl + 1;
    }
    return lines;
}

static bool fc_has_binary_ext(const ws &p)
{
    size_t dot = p.find_last_of(u'.');
    if (dot == ws::npos) return false;
    ws ext = upper(p.substr(dot));
    return ext == u".EXE" || ext == u".COM" || ext == u".SYS" || ext == u".OBJ" || ext == u".LIB" || ext == u".BIN";
}

static int fc_main()
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW_()(GetCommandLineW_()(), &argc);
    if (!argv) return -1;
    std::vector<ws> args;
    for (int i = 1; i < argc; i++) args.emplace_back((const char16_t *)argv[i]);
    LocalFree_()(argv);

    auto parse_pos_int = [](const ws &s, int &val) -> bool {
        if (s.empty()) return false;
        uint64_t v = 0;
        for (char16_t c : s) {
            if (c < u'0' || c > u'9') return false;
            v = v * 10 + (uint64_t)(c - u'0');
            if (v > 0x7FFFFFFFu) return false;
        }
        if (v == 0) return false;
        val = (int)v;
        return true;
    };

    FcOpt opt;
    std::vector<ws> files;
    for (const ws &a : args) {
        if (a.size() >= 2 && a[0] == u'/') {
            ws u = upper(a.substr(1));
            if (u == u"?") {
                out(u"Compares two files or sets of files and displays the differences between them.\n\n"
                    u"FC [/A] [/C] [/L] [/LBn] [/N] [/OFF[LINE]] [/T] [/U] [/W] [/nnnn] file1 file2\n"
                    u"FC /B file1 file2\n");
                return 0;
            }
            if (u == u"A") opt.abbrev = true;
            else if (u == u"B") opt.binary = true;
            else if (u == u"C") opt.nocase = true;
            else if (u == u"L") opt.ascii = true;
            else if (u == u"N") opt.line_num = true;
            else if (u == u"T") opt.no_tabs = true;
            else if (u == u"U") opt.unicode = true;
            else if (u == u"W") opt.compress_ws = true;
            else if (u == u"OFF" || u == u"OFFLINE") {}
            else if (istarts(u, u"LB") && u.size() > 2) {
                int v = 0;
                if (!parse_pos_int(u.substr(2), v)) { out(u"FC: Invalid switch\n"); return -1; }
                opt.max_buf = v;
            } else {
                int v = 0;
                if (parse_pos_int(u, v)) {
                    opt.resync = v;
                } else {
                    out(u"FC: Invalid switch\n");
                    return -1;
                }
            }
        } else {
            files.push_back(a);
        }
    }

    if (files.size() != 2) {
        out(u"FC: Insufficient number of file specifications\n");
        return -1;
    }

    auto read_file_bytes = [](const ws &fn, std::string &buf) -> bool {
        HANDLE h = CreateFileW_()(W(fn), 0x80000000u, 3, nullptr, 3, 0x80u, nullptr);
        if (h == BAD_H) return false;
        read_all_handle(h, buf);
        CloseHandle_()(h);
        return true;
    };

    ws f2_disp = upper(files[1]);
    out(u"Comparing files " + files[0] + u" and " + f2_disp + u"\n");

    std::string d1, d2;
    if (!read_file_bytes(files[0], d1)) { out(u"FC: cannot open " + files[0] + u" - No such file or folder\n\n"); return 2; }
    if (!read_file_bytes(files[1], d2)) { out(u"FC: cannot open " + f2_disp + u" - No such file or folder\n\n"); return 2; }

    bool do_bin = opt.binary || (!opt.ascii && (fc_has_binary_ext(files[0]) || fc_has_binary_ext(files[1])));
    if (do_bin) {
        bool diff = false;
        size_t n = std::min(d1.size(), d2.size());
        for (size_t i = 0; i < n; i++) {
            if (d1[i] != d2[i]) {
                char line[64];
                snprintf(line, sizeof line, "%08zX: %02X %02X\n", i, (unsigned char)d1[i], (unsigned char)d2[i]);
                out(from_u8(line));
                diff = true;
            }
        }
        if (d1.size() > d2.size()) {
            out(u"FC: " + files[0] + u" longer than " + f2_disp + u"\n\n");
            diff = true;
        } else if (d2.size() > d1.size()) {
            out(u"FC: " + f2_disp + u" longer than " + files[0] + u"\n\n");
            diff = true;
        }
        if (!diff) out(u"FC: no differences encountered\n\n");
        return diff ? 1 : 0;
    }

    std::vector<std::string> L1 = fc_split_lines(d1, opt);
    std::vector<std::string> L2 = fc_split_lines(d2, opt);
    std::vector<std::string> C1(L1.size()), C2(L2.size());
    for (size_t i = 0; i < L1.size(); i++) C1[i] = fc_norm_cmp(L1[i], opt);
    for (size_t i = 0; i < L2.size(); i++) C2[i] = fc_norm_cmp(L2[i], opt);

    HANDLE hOut = GetStdHandle_()((DWORD)-11);
    DWORD cmode = 0;
    bool out_is_con = (hOut && hOut != BAD_H && GetConsoleMode_()(hOut, &cmode));
    auto emit_range = [&](const std::vector<std::string> &L, size_t lo, size_t hi) {
        auto emit_one = [&](size_t idx) {
            std::string disp = opt.no_tabs ? L[idx] : fc_expand_tabs(L[idx]);
            std::string prefix;
            if (opt.line_num) {
                char b[32];
                snprintf(b, sizeof b, "%5zu:  ", idx + 1);
                prefix = b;
            }
            if (opt.unicode || out_is_con) {
                UINT cp = opt.unicode ? 65001u : GetConsoleOutputCP_()();
                ws wline = from_u8(prefix.c_str());
                if (!disp.empty() && disp.size() <= (size_t)0x7FFFFFFF) {
                    int n = MultiByteToWideChar_()(cp, 0, disp.data(), (int)disp.size(), nullptr, 0);
                    if (n > 0) {
                        ws wpart((size_t)n, u'\0');
                        MultiByteToWideChar_()(cp, 0, disp.data(), (int)disp.size(), (WCHAR *)&wpart[0], n);
                        wline += wpart;
                    }
                }
                wline += u"\r\n";
                write_to(hOut, wline, true);
            } else {
                std::string raw_out = prefix;
                raw_out.append(disp.data(), disp.size());
                raw_out += "\r\n";
                write_bytes_raw(hOut, raw_out.data(), raw_out.size());
            }
        };
        if (opt.abbrev && hi > lo + 2) {
            emit_one(lo);
            out(u"...\n");
            emit_one(hi - 1);
        } else {
            for (size_t i = lo; i < hi; i++) emit_one(i);
        }
    };

    size_t i1 = 0, i2 = 0, n1 = L1.size(), n2 = L2.size();
    bool any_diff = false;
    int resync_n = std::max(1, opt.resync);

    while (i1 < n1 || i2 < n2) {
        while (i1 < n1 && i2 < n2 && C1[i1] == C2[i2]) { i1++; i2++; }
        if (i1 >= n1 && i2 >= n2) break;
        any_diff = true;

        if (i1 >= n1) {
            out(u"***** " + files[0] + u"\n");
            out(u"***** " + f2_disp + u"\n");
            emit_range(L2, i2, n2);
            out(u"*****\n\n");
            i2 = n2;
            break;
        }
        if (i2 >= n2) {
            out(u"***** " + files[0] + u"\n");
            emit_range(L1, i1, n1);
            out(u"***** " + f2_disp + u"\n");
            out(u"*****\n\n");
            i1 = n1;
            break;
        }

        /* Find resync (r1, r2) with max(a, b) <= max_buf, clamped to remaining lines */
        size_t r1 = n1, r2 = n2;
        bool synced = false;
        size_t lim = (size_t)opt.max_buf;
        size_t max_a = std::min(lim, n1 - i1 - 1);
        size_t max_b = std::min(lim, n2 - i2 - 1);
        size_t max_dist = max_a + max_b;
        for (size_t dist = 1; dist <= max_dist && !synced; dist++) {
            size_t a_hi = std::min(dist, max_a);
            size_t a_lo = (dist > max_b) ? (dist - max_b) : 0;
            for (size_t a = a_hi; ; a--) {
                size_t b = dist - a;
                size_t p1 = i1 + a, p2 = i2 + b;
                bool ok = true;
                for (int k = 0; k < resync_n; k++) {
                    if (p1 + (size_t)k >= n1 || p2 + (size_t)k >= n2) {
                        /* At EOF on either side after matching >= 1 line, accept resync */
                        ok = (k > 0);
                        break;
                    }
                    if (C1[p1 + (size_t)k] != C2[p2 + (size_t)k]) { ok = false; break; }
                }
                if (ok) { r1 = p1; r2 = p2; synced = true; break; }
                if (a == a_lo) break;
            }
        }

        size_t s1 = (i1 > 0) ? (i1 - 1) : 0;
        size_t s2 = (i2 > 0) ? (i2 - 1) : 0;
        size_t e1 = synced ? (r1 + 1) : n1;
        size_t e2 = synced ? (r2 + 1) : n2;

        out(u"***** " + files[0] + u"\n");
        emit_range(L1, s1, e1);
        out(u"***** " + f2_disp + u"\n");
        emit_range(L2, s2, e2);
        out(u"*****\n\n");

        if (!synced) {
            if (n1 - i1 > (size_t)lim || n2 - i2 > (size_t)lim)
                out(u"Resync Failed.  Files are too different.\n");
            break;
        }
        i1 = r1 + 1;
        i2 = r2 + 1;
    }

    if (!any_diff) out(u"FC: no differences encountered\n\n");
    return any_diff ? 1 : 0;
}

} // namespace
} // namespace cli

int tt_xcopy_main(void)   { return cli::xcopy_main(); }
int tt_find_main(void)    { return cli::find_main(); }
int tt_findstr_main(void) { return cli::findstr_main(); }
int tt_fc_main(void)      { return cli::fc_main(); }
