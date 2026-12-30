/*
 * attrib.exe (builtin program, src/builtin_programs.cpp; system32 and SysWOW64): shows or changes file attributes.
 *   attrib [+R | -R] [+A | -A] [+S | -S] [+H | -H] [+O | -O] [+I | -I] [path ...] [/S [/D]] [/L]
 * Without a path: everything in the current directory. A wildcard or /S matches files only (/D: folders too); a
 * folder named outright is shown or changed itself. /S: the matching names in every subfolder as well (junctions
 * and symlinks are not followed). As Windows' attrib: a hidden or system file is left alone ("Not resetting hidden
 * file - ...") unless the same command sets or clears H / S; lines are "<13 attribute columns><full path>".
 * Exit code 0; 1 for a bad switch, a name that matches nothing or a change that failed.
 */
#include "cli_internal.h"
#include "util/try_alloc.h"
#include "util/win_path.h"
#include <set>
#include <sys/stat.h>

namespace cli {
namespace {

struct FindData { DWORD attr; DWORD t[6]; DWORD size_hi, size_lo, r0, r1; WCHAR name[260], alt[14]; WCHAR pad[8]; };
struct Flag { char16_t c; DWORD bit; int col; };
/* Windows 10/11 columns: "A  SHR       C:\x" */
const Flag flags[] = { { 'A', 0x20, 0 }, { 'S', 0x04, 3 }, { 'H', 0x02, 4 }, { 'R', 0x01, 5 }, { 'O', 0x1000, 6 }, { 'I', 0x2000, 7 } };
const DWORD SETTABLE = 0x3127;   /* R H S A TEMPORARY OFFLINE NOT_CONTENT_INDEXED: what SetFileAttributes takes */
const HANDLE BAD = (HANDLE)(LONG_PTR)-1;

struct Op { DWORD set = 0, clear = 0; bool sub = false, dirs = false; };

/* live file symlinks do not carry FILE_ATTRIBUTE_REPARSE_POINT; never follow them into SetFileAttributesW */
bool is_unix_symlink(const ws &path)
{
    std::string u8 = to_u8(path);
    char *u = u8.empty() ? nullptr : tt_win_to_unix(u8.c_str());
    if (!u) return false;
    struct stat st;
    bool lnk = !lstat(u, &st) && S_ISLNK(st.st_mode);
    free(u);
    return lnk;
}

/* one name: its line, or the change; false when the change failed */
bool apply(const Op &op, const ws &path, DWORD a)
{
    DWORD both = op.set | op.clear;
    if (!both) {
        ws line(13, u' ');
        for (const Flag &f : flags) if (a & f.bit) line[f.col] = f.c;
        out(line + path + u"\n");
        return true;
    }
    if ((a & 0x04) && !(both & 0x04)) { out(u"Not resetting system file - " + path + u"\n"); return true; }
    if ((a & 0x02) && !(both & 0x02)) { out(u"Not resetting hidden file - " + path + u"\n"); return true; }
    if ((a & 0x400u) || is_unix_symlink(path)) { out(u"Access denied - " + path + u"\n"); return false; }
    DWORD n = ((a & SETTABLE) | op.set) & ~op.clear;
    if (SetFileAttributesW_()(W(path), n ? n : 0x80 /* FILE_ATTRIBUTE_NORMAL */)) return true;
    out(u"Access denied - " + path + u"\n");
    return false;
}

bool dir_id(const ws &dir, std::pair<dev_t, ino_t> &id)
{
    std::string u8 = to_u8(dir);
    char *u = u8.empty() ? nullptr : tt_win_to_unix(u8.c_str());
    if (!u) return false;
    struct stat st;
    bool ok = !lstat(u, &st) && S_ISDIR(st.st_mode);
    free(u);
    if (ok) id = { st.st_dev, st.st_ino };
    return ok;
}

/* the names matching pat in dir (dir ends in a separator), and with /S in every subfolder; the count found */
int walk(const Op &op, const ws &root_dir, const ws &pat, bool named, bool &failed)
{
    int found = 0;
    struct Frame { ws dir; bool expanded; bool has_id; std::pair<dev_t, ino_t> did; };
    std::vector<Frame> stack;
    std::set<std::pair<dev_t, ino_t>> active;
    if (!tt::try_vec_grow(stack, 1)) { failed = true; return 0; }
    stack.push_back({ root_dir, false, false, {} });
    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        if (stack[top].expanded) {
            if (stack[top].has_id) active.erase(stack[top].did);
            stack.pop_back();
            continue;
        }
        ws dir = stack[top].dir;
        std::pair<dev_t, ino_t> did{};
        if (dir_id(dir, did)) {
            if (active.count(did)) { stack.pop_back(); continue; }
            if (!tt::try_alloc_probe(sizeof(did) + 64u)) { failed = true; break; }
            active.insert(did);
            stack[top].has_id = true;
            stack[top].did = did;
        }
        stack[top].expanded = true;
        FindData fd;
        HANDLE h = FindFirstFileW_()(W(dir + pat), &fd);
        if (h != BAD) {
            do {
                ws n((const char16_t *)fd.name);
                if (!tt_is_safe_win_child_name(n)) continue;
                if (fd.attr & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) continue;
                if ((fd.attr & 0x10) && !op.dirs && !named) continue;
                found++;
                if (!apply(op, dir + n, fd.attr)) failed = true;
            } while (FindNextFileW_()(h, &fd));
            FindClose_()(h);
        }
        if (!op.sub || (h = FindFirstFileW_()(W(dir + u"*"), &fd)) == BAD) continue;
        std::vector<ws> subs;   /* closed before descending: no open search per level of a deep tree */
        do {
            ws n((const char16_t *)fd.name);
            if ((fd.attr & 0x10) && !(fd.attr & 0x400u) && tt_is_safe_win_child_name(n)) {
                if (!tt::try_vec_grow(subs, subs.size() + 1)) { failed = true; break; }
                subs.push_back(dir + n + u"\\");
            }
        } while (FindNextFileW_()(h, &fd));
        FindClose_()(h);
        size_t need = 0;
        if (!subs.empty()) {
            if (!tt::checked_add(stack.size(), subs.size(), &need) || !tt::try_vec_grow(stack, need)) {
                failed = true;
                break;
            }
            for (size_t i = subs.size(); i-- > 0;)
                stack.push_back({ std::move(subs[i]), false, false, {} });
        }
    }
    return found;
}

int attrib_main()
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW_()(GetCommandLineW_()(), &argc);
    if (!argv) return 1;
    std::vector<ws> a;
    for (int i = 1; i < argc; i++) a.emplace_back((const char16_t *)argv[i]);
    LocalFree_()(argv);
    Op op;
    std::vector<ws> specs;
    for (const ws &s : a) {
        if (s.size() == 2 && (s[0] == '+' || s[0] == '-')) {
            const Flag *f = nullptr;
            for (const Flag &g : flags) if (uc(s[1]) == g.c) f = &g;
            if (!f) { out(u"Parameter format not correct - " + s + u"\n"); return 1; }
            (s[0] == '+' ? op.set : op.clear) |= f->bit;
        } else if (s.size() == 2 && s[0] == '/') {
            char16_t c = uc(s[1]);
            if (c == 'S') op.sub = true;
            else if (c == 'D') op.dirs = true;
            else if (c == 'L') {}   /* accepted; the name as found is shown or changed */
            else if (c == '?') { out(u"Displays or changes file attributes.\n\nATTRIB [+R | -R] [+A | -A] [+S | -S] [+H | -H] [+O | -O] [+I | -I]\n       [drive:][path][filename] [/S [/D]] [/L]\n"); return 0; }
            else { out(u"Parameter format not correct - " + s + u"\n"); return 1; }
        } else if (!s.empty() && (s[0] == '+' || s[0] == '-' || s[0] == '/')) {
            out(u"Parameter format not correct - " + s + u"\n");
            return 1;
        } else specs.push_back(s);
    }
    if (specs.empty()) specs.push_back(u"*");
    if (op.set & op.clear) { out(u"Parameter format not correct - \n"); return 1; }
    bool failed = false;
    for (const ws &s : specs) {
        ws full = s;
        WCHAR b[1024];
        DWORD l = GetFullPathNameW_()(W(s), 1024, b, nullptr);
        if (l && l < 1024) full.assign((const char16_t *)b, l);
        else if (l >= 1024) {
            ws dyn;
            for (int tries = 0; tries < 4; tries++) {
                if (!tt::try_str_reset_resize(dyn, l)) break;
                DWORD l2 = GetFullPathNameW_()(W(s), l, (WCHAR *)&dyn[0], nullptr);
                if (!l2) break;
                if (l2 < l) { dyn.resize(l2); full = std::move(dyn); break; }
                l = l2;
            }
        }
        size_t cut = full.find_last_of(u"\\/");
        if (cut == ws::npos || cut + 1 == full.size()) { out(u"File not found - " + full + u"\n"); failed = true; continue; }
        ws pat = full.substr(cut + 1);
        bool named = pat.find_first_of(u"*?") == ws::npos && !op.sub;   /* a folder named outright counts */
        if (!walk(op, full.substr(0, cut + 1), pat, named, failed)) { out(u"File not found - " + full + u"\n"); failed = true; }
    }
    return failed ? 1 : 0;
}

} // namespace
} // namespace cli

int tt_attrib_main(void) { return cli::attrib_main(); }
