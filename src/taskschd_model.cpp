/*
 * Task Scheduler model (src/taskschd.h): task XML as an element tree (parse, schema check, write),
 * the task store and the times time-based triggers fire at.
 *
 * Store, as on Windows: every task is a file of Task Scheduler XML (UTF-16 with BOM) under the prefix's
 * C:\windows\system32\Tasks, folders are directories there. What Windows keeps in the registry's
 * TaskCache (last run, last result, security descriptors) lives in <prefix>/tasksched/state, and the
 * scheduler service's running instances in <prefix>/tasksched/run (src/taskschd_engine.cpp).
 */
#include "taskschd.h"
#include "util/ascii.h"
#include "util/fd_io.h"
#include "util/flock_ns.h"
#include "util/open_eintr.h"
#include "util/time64.h"
#include "util/try_alloc.h"
#include <dirent.h>
#include <fcntl.h>
#include <locale.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <openssl/sha.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <new>

namespace ts {

pthread_mutex_t tree_lock = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ the tree */

namespace {
template <typename V>
bool try_vec_grow(V &v)
{
    if (v.size() < v.capacity()) return true;
    size_t nc = v.capacity() ? v.capacity() * 2 : 8;
    size_t nb = 0;
    if (nc > v.max_size() || !tt::checked_mul(nc, sizeof(typename V::value_type), &nb) || !tt::try_alloc_probe(nb))
        return false;
    v.reserve(nc);
    return true;
}
void node_delete_zero(Node *n)
{
    for (Node *k : n->kids) {
        k->parent = nullptr;
        if (__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL) == 0)
            node_delete_zero(k);
    }
    delete n;
}
} // namespace

Node *node_new(const std::string &name) { Node *n = new (std::nothrow) Node; if (!n) return nullptr; n->name = name; return n; }
void node_ref(Node *n) { if (n) __atomic_add_fetch(&n->refs, 1, __ATOMIC_ACQ_REL); }
void node_unref(Node *n)
{
    if (!n || __atomic_sub_fetch(&n->refs, 1, __ATOMIC_ACQ_REL)) return;
    std::vector<Node *> stack;
    Node *cur = n;
    for (;;) {
        for (Node *k : cur->kids) {
            k->parent = nullptr;
            if (__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                if (try_vec_grow(stack))
                    stack.push_back(k);
                else
                    node_delete_zero(k);
            }
        }
        delete cur;
        if (stack.empty()) break;
        cur = stack.back();
        stack.pop_back();
    }
}
Node *node_clone(const Node *n)
{
    if (!n) return nullptr;
    Node *c = node_new(n->name);
    if (!c) return nullptr;
    c->text = n->text; c->attrs = n->attrs;
    for (const Node *k : n->kids) {
        Node *kc = node_clone(k);
        if (!kc) { node_unref(c); return nullptr; }
        kc->parent = c;
        c->kids.push_back(kc);
    }
    return c;
}

/* schema order of the children of an element (the order Windows writes them in); others go last */
static int rank(const std::string &parent, const std::string &kid)
{
    static const char *const task[] = { "RegistrationInfo", "Triggers", "Principals", "Settings", "Actions", "Data", nullptr };
    static const char *const reg[] = { "Date", "Author", "Version", "Description", "Documentation", "URI", "SecurityDescriptor", "Source", nullptr };
    static const char *const trig[] = { "Repetition", "StartBoundary", "EndBoundary", "ExecutionTimeLimit", "Enabled", "Subscription", "UserId",
                                        "StateChange", "Delay", "RandomDelay", "ScheduleByDay", "ScheduleByWeek", "ScheduleByMonth",
                                        "ScheduleByMonthDayOfWeek", "ValueQueries", nullptr };
    static const char *const rep[] = { "Interval", "Duration", "StopAtDurationEnd", nullptr };
    static const char *const exec[] = { "Command", "Arguments", "WorkingDirectory", nullptr };
    static const char *const com[] = { "ClassId", "Data", nullptr };
    static const char *const prin[] = { "UserId", "GroupId", "DisplayName", "LogonType", "RunLevel", nullptr };
    static const char *const week[] = { "DaysOfWeek", "WeeksInterval", nullptr };
    static const char *const days[] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", nullptr };
    static const char *const set[] = { "AllowStartOnDemand", "RestartOnFailure", "MultipleInstancesPolicy", "DisallowStartIfOnBatteries",
                                       "StopIfGoingOnBatteries", "AllowHardTerminate", "StartWhenAvailable", "RunOnlyIfNetworkAvailable",
                                       "NetworkSettings", "IdleSettings", "Enabled", "Hidden", "RunOnlyIfIdle", "WakeToRun",
                                       "ExecutionTimeLimit", "Priority", "DeleteExpiredTaskAfter", nullptr };
    static const char *const idle[] = { "Duration", "WaitTimeout", "StopOnIdleEnd", "RestartOnIdle", nullptr };
    static const char *const restart[] = { "Interval", "Count", nullptr };
    static const char *const bymonth[] = { "DaysOfMonth", "Months", nullptr };
    static const char *const bydow[] = { "Weeks", "DaysOfWeek", "Months", nullptr };
    static const char *const months[] = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
                                          "November", "December", nullptr };
    const char *const *t = nullptr;
    if (parent == "Task") t = task;
    else if (parent == "RegistrationInfo") t = reg;
    else if (parent.size() > 7 && !parent.compare(parent.size() - 7, 7, "Trigger")) t = trig;
    else if (parent == "Repetition") t = rep;
    else if (parent == "Exec") t = exec;
    else if (parent == "ComHandler") t = com;
    else if (parent == "Principal") t = prin;
    else if (parent == "ScheduleByWeek") t = week;
    else if (parent == "DaysOfWeek") t = days;
    else if (parent == "Settings") t = set;
    else if (parent == "IdleSettings") t = idle;
    else if (parent == "RestartOnFailure") t = restart;
    else if (parent == "ScheduleByMonth") t = bymonth;
    else if (parent == "ScheduleByMonthDayOfWeek") t = bydow;
    else if (parent == "Months") t = months;
    if (t) for (int i = 0; t[i]; i++) if (kid == t[i]) return i;
    return 1000;
}
void insert(Node *parent, Node *kid)
{
    if (!parent || !kid) return;
    int r = rank(parent->name, kid->name);
    size_t at = parent->kids.size();
    if (r < 1000)
        for (size_t i = 0; i < parent->kids.size(); i++) if (rank(parent->name, parent->kids[i]->name) > r) { at = i; break; }
    parent->kids.insert(parent->kids.begin() + (long)at, kid);
    kid->parent = parent;
}
void detach(Node *n)
{
    Node *p = n->parent;
    if (!p) return;
    auto it = std::find(p->kids.begin(), p->kids.end(), n);
    if (it != p->kids.end()) p->kids.erase(it);
    n->parent = nullptr;
    node_unref(n);
}
static Node *kid(Node *n, const std::string &name, bool create)
{
    if (!n) return nullptr;
    for (Node *k : n->kids) if (k->name == name) return k;
    if (!create) return nullptr;
    Node *k = node_new(name);
    if (!k) return nullptr;
    insert(n, k);
    return k;
}
Node *find(Node *n, const std::string &path, bool create)
{
    size_t s = 0;
    while (n && s <= path.size()) {
        size_t e = path.find('/', s);
        if (e == std::string::npos) e = path.size();
        if (e > s) n = kid(n, path.substr(s, e - s), create);
        s = e + 1;
    }
    return n;
}
std::string text(Node *n, const std::string &path, const char *def) { Node *k = find(n, path); return k ? k->text : def; }
bool has(Node *n, const std::string &path) { return find(n, path) != nullptr; }
void set_text(Node *n, const std::string &path, const std::string &v) { Node *k = find(n, path, true); if (k) k->text = v; }
void remove(Node *n, const std::string &path) { if (Node *k = find(n, path)) detach(k); }
const std::string *attr(const Node *n, const char *name)
{
    if (!n) return nullptr;
    for (auto &a : n->attrs) if (a.first == name) return &a.second;
    return nullptr;
}
void set_attr(Node *n, const char *name, const std::string &v)
{
    if (!n) return;
    for (auto &a : n->attrs) if (a.first == name) { a.second = v; return; }
    n->attrs.emplace_back(name, v);
}

/* ------------------------------------------------------------------ XML */

namespace {
/* Nesting depth bound (keeps schema/hostile-XML 40-deep rejection); attribute/node counts are unbounded and fallibly allocated. */
constexpr int MAX_DEPTH = 32;
struct Parser {
    const std::string &s; size_t i = 0; bool oom = false;
    explicit Parser(const std::string &x) : s(x) {}
    bool eof() const { return i >= s.size(); }
    void ws() { while (!eof() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }
    bool starts(const char *p) const { return !s.compare(i, strlen(p), p); }
    bool skip_to(const char *end) { size_t e = s.find(end, i); if (e == std::string::npos) return false; i = e + strlen(end); return true; }
    static bool name_char(char c) { return isalnum((unsigned char)c) || c == '_' || c == ':' || c == '-' || c == '.' || (unsigned char)c >= 0x80; }
    bool read_name(std::string *out)
    {
        size_t b = i;
        if (eof() || !(isalpha((unsigned char)s[i]) || s[i] == '_' || s[i] == ':' || (unsigned char)s[i] >= 0x80)) return false;
        while (!eof() && name_char(s[i])) i++;
        size_t len = i - b;
        if (!tt::try_str_reset_resize(*out, len)) { oom = true; return false; }
        memcpy(out->data(), s.data() + b, len);
        return true;
    }
    /* entity references in text and attribute values (appends into fallible TryBuf) */
    bool unescape_append(size_t b, size_t end, tt::TryBuf *out)
    {
        for (size_t k = b; k < end; k++) {
            if (s[k] == '<') return false;
            if (s[k] != '&') {
                size_t run = k + 1;
                while (run < end && s[run] != '&' && s[run] != '<') run++;
                if (!out->append(s.data() + k, run - k)) { oom = true; return false; }
                k = run - 1;
                continue;
            }
            size_t e = s.find(';', k);
            if (e == std::string::npos || e >= end) return false;
            size_t elen = e - (k + 1);
            const char *ep = s.data() + k + 1;
            char lit[5]; size_t llen = 0;
            if (elen == 2 && !memcmp(ep, "lt", 2)) { lit[0] = '<'; llen = 1; }
            else if (elen == 2 && !memcmp(ep, "gt", 2)) { lit[0] = '>'; llen = 1; }
            else if (elen == 3 && !memcmp(ep, "amp", 3)) { lit[0] = '&'; llen = 1; }
            else if (elen == 4 && !memcmp(ep, "quot", 4)) { lit[0] = '"'; llen = 1; }
            else if (elen == 4 && !memcmp(ep, "apos", 4)) { lit[0] = '\''; llen = 1; }
            else if (elen > 1 && ep[0] == '#' && elen < 16) {
                char tmp[16]; memcpy(tmp, ep, elen); tmp[elen] = 0;
                char *endp;
                unsigned long c = tmp[1] == 'x' ? strtoul(tmp + 2, &endp, 16) : strtoul(tmp + 1, &endp, 10);
                if (*endp || !c || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return false;   /* (a surrogate is no character) */
                if (c < 0x80) { lit[0] = (char)c; llen = 1; }
                else if (c < 0x800) { lit[0] = (char)(0xC0 | c >> 6); lit[1] = (char)(0x80 | (c & 63)); llen = 2; }
                else if (c < 0x10000) { lit[0] = (char)(0xE0 | c >> 12); lit[1] = (char)(0x80 | ((c >> 6) & 63)); lit[2] = (char)(0x80 | (c & 63)); llen = 3; }
                else { lit[0] = (char)(0xF0 | c >> 18); lit[1] = (char)(0x80 | ((c >> 12) & 63)); lit[2] = (char)(0x80 | ((c >> 6) & 63)); lit[3] = (char)(0x80 | (c & 63)); llen = 4; }
            } else return false;
            if (!out->append(lit, llen)) { oom = true; return false; }
            k = e;
        }
        return true;
    }
    /* comments, processing instructions, a doctype */
    bool misc()
    {
        for (;;) {
            ws();
            if (starts("<!--")) { if (!skip_to("-->")) return false; }
            else if (starts("<?")) { if (!skip_to("?>")) return false; }
            else if (starts("<!DOCTYPE")) { if (!skip_to(">")) return false; }
            else return true;
        }
    }
    /* Iterative element parser: no C++ recursion, fallible OOM checks, unbounded attrs/nodes. */
    Node *parse_root()
    {
        struct Frame { Node *e; tt::TryBuf txt; };
        std::vector<Frame> frames;
        Node *root = nullptr;
        auto fail = [&]() -> Node * { if (root) node_unref(root); return nullptr; };
        auto open_elem = [&]() -> bool {
            if (eof() || s[i] != '<') return false;
            if ((int)frames.size() >= MAX_DEPTH) return false;
            i++;
            std::string n;
            if (!read_name(&n) || n.empty()) return false;
            Node *e = new (std::nothrow) Node;
            if (!e) { oom = true; return false; }
            e->name = std::move(n);
            bool self_close = false;
            for (;;) {
                ws();
                if (eof()) { node_unref(e); return false; }
                if (starts("/>")) { i += 2; self_close = true; break; }
                if (s[i] == '>') { i++; break; }
                std::string an;
                if (!read_name(&an) || an.empty()) { node_unref(e); return false; }
                ws();
                if (eof() || s[i] != '=') { node_unref(e); return false; }
                i++; ws();
                if (eof() || (s[i] != '"' && s[i] != '\'')) { node_unref(e); return false; }
                char q = s[i++];
                size_t end = s.find(q, i);
                if (end == std::string::npos || attr(e, an.c_str())) { node_unref(e); return false; }
                tt::TryBuf vb;
                if (!unescape_append(i, end, &vb)) { node_unref(e); return false; }
                std::string v;
                if (!tt::try_str_reset_resize(v, vb.size())) { oom = true; node_unref(e); return false; }
                if (vb.size()) memcpy(v.data(), vb.data(), vb.size());
                if (!try_vec_grow(e->attrs)) { oom = true; node_unref(e); return false; }
                e->attrs.emplace_back(std::move(an), std::move(v));
                i = end + 1;
            }
            if (!root) {
                root = e;
            } else {
                Node *par = frames.back().e;
                if (!try_vec_grow(par->kids)) { oom = true; node_unref(e); return false; }
                e->parent = par;
                par->kids.push_back(e);
            }
            if (!self_close) {
                if (!try_vec_grow(frames)) { oom = true; return false; }
                frames.push_back(Frame{ e, tt::TryBuf() });
            }
            return true;
        };
        if (!open_elem()) return fail();
        while (!frames.empty()) {
            if (eof()) return fail();
            if (starts("</")) {
                i += 2;
                std::string close;
                if (!read_name(&close)) return fail();
                ws();
                Frame &top = frames.back();
                if (close != top.e->name || eof() || s[i] != '>') return fail();
                i++;
                if (top.e->kids.empty() && top.txt.size()) {
                    if (!tt::try_str_reset_resize(top.e->text, top.txt.size())) { oom = true; return fail(); }
                    memcpy(top.e->text.data(), top.txt.data(), top.txt.size());
                }
                frames.pop_back();
                continue;
            }
            if (starts("<!--")) { if (!skip_to("-->")) return fail(); continue; }
            if (starts("<?")) { if (!skip_to("?>")) return fail(); continue; }
            if (starts("<![CDATA[")) {
                size_t b = i + 9, end = s.find("]]>", b);
                if (end == std::string::npos) return fail();
                if (!frames.back().txt.append(s.data() + b, end - b)) { oom = true; return fail(); }
                i = end + 3;
                continue;
            }
            if (s[i] == '<') {
                if (!open_elem()) return fail();
                continue;
            }
            size_t end = s.find('<', i);
            if (end == std::string::npos) return fail();
            if (!unescape_append(i, end, &frames.back().txt)) return fail();
            i = end;
        }
        return root;
    }
};

bool escape(tt::TryBuf &o, const std::string &v, bool in_attr)
{
    for (char c : v) {
        bool ok;
        if (c == '&') ok = o.append("&amp;", 5);
        else if (c == '<') ok = o.append("&lt;", 4);
        else if (c == '>') ok = o.append("&gt;", 4);
        else if (in_attr && c == '"') ok = o.append("&quot;", 6);
        else ok = o.append(&c, 1);
        if (!ok) return false;
    }
    return true;
}
bool write_node(tt::TryBuf &o, const Node *root)
{
    struct WFrame { const Node *n; size_t idx; int depth; bool opened; };
    std::vector<WFrame> st;
    if (!try_vec_grow(st)) return false;
    st.push_back(WFrame{ root, 0, 0, false });
    auto indent = [&](int d) -> bool {
        static const char sp[32] = "                               ";
        int rem = d * 2;
        while (rem > 0) { int k = rem > 31 ? 31 : rem; if (!o.append(sp, (size_t)k)) return false; rem -= k; }
        return true;
    };
    while (!st.empty()) {
        WFrame &f = st.back();
        const Node *n = f.n;
        if (!f.opened) {
            f.opened = true;
            if (!indent(f.depth) || !o.append("<", 1) || !o.append(n->name.data(), n->name.size())) return false;
            for (auto &a : n->attrs) {
                if (!o.append(" ", 1) || !o.append(a.first.data(), a.first.size()) ||
                    !o.append("=\"", 2) || !escape(o, a.second, true) || !o.append("\"", 1))
                    return false;
            }
            if (n->kids.empty() && n->text.empty()) {
                if (!o.append(" />\r\n", 5)) return false;
                st.pop_back();
                continue;
            }
            if (!o.append(">", 1)) return false;
            if (n->kids.empty()) {
                if (!escape(o, n->text, false) || !o.append("</", 2) ||
                    !o.append(n->name.data(), n->name.size()) || !o.append(">\r\n", 3))
                    return false;
                st.pop_back();
                continue;
            }
            if (!o.append("\r\n", 2)) return false;
        }
        if (f.idx < n->kids.size()) {
            const Node *kid = n->kids[f.idx++];
            int nd = f.depth + 1;
            if (!try_vec_grow(st)) return false;
            st.push_back(WFrame{ kid, 0, nd, false });
            continue;
        }
        if (!indent(f.depth) || !o.append("</", 2) ||
            !o.append(n->name.data(), n->name.size()) || !o.append(">\r\n", 3))
            return false;
        st.pop_back();
    }
    return true;
}
} // namespace

static HRESULT parse_doc(const std::string &xml, Node **out)
{
    *out = nullptr;
    Parser p(xml);
    if (p.starts("\xEF\xBB\xBF")) p.i = 3;
    if (!p.misc()) return SCHED_E_MALFORMEDXML;
    Node *root = p.parse_root();
    if (!root) return p.oom ? E_OUTOFMEMORY : SCHED_E_MALFORMEDXML;
    if (!p.misc() || !p.eof()) { node_unref(root); return SCHED_E_MALFORMEDXML; }
    *out = root;
    return S_OK;
}

std::string write_xml(const Node *n, bool decl)
{
    tt::TryBuf o;
    if (decl && !o.append("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n", 41)) return "";
    if (!write_node(o, n)) return "";
    std::string r;
    if (!o.size() || !tt::try_str_reset_resize(r, o.size())) return "";
    memcpy(r.data(), o.data(), o.size());
    return r;
}

bool utf16_file_to_utf8(const std::vector<uint8_t> &b, std::string *out)
{
    out->clear();
    if (b.size() >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF) || (b.size() >= 4 && b[1] == 0 && b[0] == '<') ||
                          (b.size() >= 4 && b[0] == 0 && b[1] == '<'))) {   /* (UTF-16BE without a BOM, too) */
        bool be = b[0] == 0xFE || b[0] == 0;
        size_t start = (b[0] == 0xFF || b[0] == 0xFE) ? 2 : 0;
        size_t nchars = (b.size() - start) / 2;
        size_t wbytes = 0;
        if (!tt::checked_mul(nchars + 1, sizeof(WCHAR), &wbytes)) return false;
        WCHAR *w = (WCHAR *)malloc(wbytes);
        if (!w) return false;
        for (size_t i = 0; i < nchars; i++) {
            size_t off = start + i * 2;
            w[i] = be ? (WCHAR)(b[off] << 8 | b[off + 1]) : (WCHAR)(b[off] | b[off + 1] << 8);
        }
        w[nchars] = 0;
        char *u = tt_w2u(w, -1);
        free(w);
        if (!u) return false;
        size_t ulen = strlen(u);
        if (!tt::try_str_reset_resize(*out, ulen)) { free(u); return false; }
        if (ulen) memcpy(out->data(), u, ulen);
        free(u);
        return true;
    }
    size_t off = (b.size() >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) ? 3 : 0;
    size_t n = b.size() - off;
    if (!tt::try_str_reset_resize(*out, n)) return false;
    if (n) memcpy(out->data(), b.data() + off, n);
    return true;
}

std::string utf16_file_to_utf8(const std::vector<uint8_t> &b)
{
    std::string r;
    (void)utf16_file_to_utf8(b, &r);
    return r;
}

/* ------------------------------------------------------------------ values */

bool parse_bool(const std::string &s, bool *v)
{
    if (s == "true" || s == "1") { *v = true; return true; }
    if (s == "false" || s == "0") { *v = false; return true; }
    return false;
}
/* M6: every number is digits, a fraction only in the seconds (P1.2.3D was 1.2 days: atof stopped at the second dot),
 * and the total stays far from int64 overflow (P999999999999Y overflowed it) */
bool parse_duration(const std::string &s, int64_t *secs)
{
    if (s.size() < 2 || s[0] != 'P') return false;
    double total = 0; bool in_time = false, any = false;
    for (size_t i = 1; i < s.size();) {
        if (s[i] == 'T') { if (in_time || i + 1 == s.size()) return false; in_time = true; i++; continue; }
        size_t b = i, dots = 0;
        while (i < s.size() && (isdigit((unsigned char)s[i]) || s[i] == '.')) dots += s[i++] == '.';
        if (i == b || i >= s.size() || i - b > 18 || dots > 1 || s[b] == '.' || s[i - 1] == '.') return false;
        char u = s[i++];
        if (dots && !(in_time && u == 'S')) return false;
        static const locale_t c_num = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
        char nb[24];
        size_t nlen = i - 1 - b;
        memcpy(nb, s.data() + b, nlen);
        nb[nlen] = '\0';
        double v = c_num ? strtod_l(nb, nullptr, c_num) : strtod(nb, nullptr);
        int64_t mul;
        if (!in_time) mul = u == 'Y' ? 365 * 86400LL : u == 'M' ? 30 * 86400LL : u == 'W' ? 7 * 86400LL : u == 'D' ? 86400 : -1;
        else mul = u == 'H' ? 3600 : u == 'M' ? 60 : u == 'S' ? 1 : -1;
        if (mul < 0) return false;
        total += v * (double)mul;
        if (total > 1e15) return false;
        any = true;
    }
    if (!any) return false;
    *secs = (int64_t)total;
    return true;
}
static bool digits(const std::string &s, size_t at, size_t n)
{
    if (at + n > s.size()) return false;
    for (size_t k = at; k < at + n; k++) if (!isdigit((unsigned char)s[k])) return false;
    return true;
}
static int num(const std::string &s, size_t at, size_t n) { int v = 0; for (size_t k = at; k < at + n; k++) v = v * 10 + (s[k] - '0'); return v; }
int days_in_month(int y, int m)
{
    if (m < 1 || m > 12) return 0;
    static const int d[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return m == 2 && ((y % 4 == 0 && y % 100) || y % 400 == 0) ? 29 : d[m - 1];
}
/* a wall clock time -> seconds. One that does not exist rolls over (a 13th month is the next January, a time the clocks
 * skip is as much later); one that comes twice is the first. (Bug: mktime() answers both by the call before it.) */
int64_t wall_time(int Y, int M, int D, int h, int m, int sec)
{
    int64_t months = Y * 12LL + M - 1, y = months >= 0 ? months / 12 : (months - 11) / 12;
    int64_t utc = (tt_days_from_civil(y, (int)(months - y * 12) + 1, 1) + D - 1) * 86400 + h * 3600LL + m * 60 + sec;
    auto off = [](int64_t t) -> int64_t { struct tm tm; return tt_localtime64(t, &tm) ? tm.tm_gmtoff : 0; };
    tzset();   /* the host's zone may have changed; localtime_r() does not look */
    int64_t before = off(utc - 86400), after = off(utc + 86400);   /* (every zone is within 14 hours) */
    if (before != after && off(utc - before) != before && off(utc - after) == after) return utc - after;
    return utc - before;
}
bool parse_systime(const WORD st[8], int64_t *t)
{
    if (st[0] < 1601 || st[0] > 30827 || st[3] < 1 || st[3] > days_in_month(st[0], st[1]) || st[4] > 23 || st[5] > 59 || st[6] > 59 || st[7] > 999) return false;
    *t = wall_time(st[0], st[1], st[3], st[4], st[5], st[6]);
    return true;
}
/* M6: digits only (%4d took a sign or a space), the day within its month (2026-02-31 was March 3), zone offsets in range */
bool parse_time(const std::string &s, int64_t *t)
{
    if (!digits(s, 0, 4) || s.size() < 10 || s[4] != '-' || !digits(s, 5, 2) || s[7] != '-' || !digits(s, 8, 2)) return false;
    int Y = num(s, 0, 4), M = num(s, 5, 2), D = num(s, 8, 2), h = 0, m = 0, sec = 0;
    size_t i = 10;
    if (i < s.size() && s[i] == 'T') {
        if (!digits(s, 11, 2) || s.size() < 19 || s[13] != ':' || !digits(s, 14, 2) || s[16] != ':' || !digits(s, 17, 2)) return false;
        h = num(s, 11, 2); m = num(s, 14, 2); sec = num(s, 17, 2);
        i = 19;
        if (i < s.size() && s[i] == '.') { i++; size_t f = i; while (i < s.size() && isdigit((unsigned char)s[i])) i++; if (i == f) return false; }
    }
    if (M < 1 || M > 12 || D < 1 || D > days_in_month(Y, M) || h > 23 || m > 59 || sec > 59) return false;
    if (i == s.size()) { *t = wall_time(Y, M, D, h, m, sec); return true; }
    int off = 0;
    if (s[i] == 'Z' && i + 1 == s.size()) off = 0;
    else if ((s[i] == '+' || s[i] == '-') && s.size() - i == 6 && digits(s, i + 1, 2) && s[i + 3] == ':' && digits(s, i + 4, 2)) {
        int oh = num(s, i + 1, 2), om = num(s, i + 4, 2);
        if (oh > 14 || om > 59 || (oh == 14 && om)) return false;
        off = (oh * 60 + om) * 60;
        if (s[i] == '-') off = -off;
    } else return false;
    *t = tt_days_from_civil(Y, M, D) * 86400 + h * 3600 + m * 60 + sec - off;
    return true;
}
std::string format_time(int64_t t)
{
    struct tm tm;
    if (!tt_localtime64(t, &tm)) return "";
    char b[32];
    snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return b;
}
static int64_t day_of(const struct tm &tm) { return tt_days_from_civil(tm.tm_year + 1900LL, tm.tm_mon + 1, tm.tm_mday); }
double to_date(int64_t t)
{
    struct tm tm;
    if (!tt_localtime64(t, &tm)) return 0.0;
    return (double)(day_of(tm) * 86400 + tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec) / 86400.0 + 25569.0;   /* the local wall clock in days from 1899-12-30 */
}

/* ------------------------------------------------------------------ the schema check */

namespace {
enum Kind { K_TEXT, K_BOOL, K_DUR, K_TIME, K_INT, K_ENUM };
struct Leaf { const char *name; Kind kind; const char *values; };
const Leaf leaves[] = {
    { "Enabled", K_BOOL, nullptr }, { "Hidden", K_BOOL, nullptr }, { "AllowStartOnDemand", K_BOOL, nullptr },
    { "DisallowStartIfOnBatteries", K_BOOL, nullptr }, { "StopIfGoingOnBatteries", K_BOOL, nullptr }, { "AllowHardTerminate", K_BOOL, nullptr },
    { "StartWhenAvailable", K_BOOL, nullptr }, { "RunOnlyIfNetworkAvailable", K_BOOL, nullptr }, { "RunOnlyIfIdle", K_BOOL, nullptr },
    { "WakeToRun", K_BOOL, nullptr }, { "StopOnIdleEnd", K_BOOL, nullptr }, { "RestartOnIdle", K_BOOL, nullptr },
    { "StopAtDurationEnd", K_BOOL, nullptr }, { "DisallowStartOnRemoteAppSession", K_BOOL, nullptr }, { "UseUnifiedSchedulingEngine", K_BOOL, nullptr },
    { "ExecutionTimeLimit", K_DUR, nullptr }, { "DeleteExpiredTaskAfter", K_DUR, nullptr }, { "Interval", K_DUR, nullptr },
    { "Duration", K_DUR, nullptr }, { "Delay", K_DUR, nullptr }, { "RandomDelay", K_DUR, nullptr }, { "WaitTimeout", K_DUR, nullptr },
    { "StartBoundary", K_TIME, nullptr }, { "EndBoundary", K_TIME, nullptr },
    { "Priority", K_INT, "0 10" }, { "Count", K_INT, "1 999" }, { "DaysInterval", K_INT, "1 365" }, { "WeeksInterval", K_INT, "1 52" },
    { "MultipleInstancesPolicy", K_ENUM, "|Parallel|Queue|IgnoreNew|StopExisting|" },
    { "LogonType", K_ENUM, "|S4U|Password|InteractiveToken|InteractiveTokenOrPassword|Group|ServiceAccount|None|" },
    { "RunLevel", K_ENUM, "|LeastPrivilege|HighestAvailable|" },
};
const char *const task_kids[] = { "RegistrationInfo", "Triggers", "Settings", "Data", "Principals", "Actions", nullptr };
const char *const trigger_names[] = { "BootTrigger", "RegistrationTrigger", "IdleTrigger", "TimeTrigger", "EventTrigger", "LogonTrigger",
                                      "SessionStateChangeTrigger", "CalendarTrigger", "WnfStateChangeTrigger", nullptr };
const char *const action_names[] = { "Exec", "ComHandler", "SendEmail", "ShowMessage", nullptr };
bool in(const char *const *list, const std::string &n) { for (int i = 0; list[i]; i++) if (n == list[i]) return true; return false; }

HRESULT check_leaves(Node *n, bool in_data)
{
    if (in_data) return S_OK;
    for (Node *k : n->kids) {
        if (k->name == "Data" && n->name == "ComHandler") continue;   /* free-form */
        if (k->name == "ValueQueries" || k->name == "Subscription") continue;
        if (k->kids.empty()) {
            for (const Leaf &l : leaves) {
                if (k->name != l.name) continue;
                std::string v = k->text;
                if (l.kind == K_TEXT) break;
                /* whitespace around a value is allowed by the schema's collapse rule */
                while (!v.empty() && isspace((unsigned char)v.back())) v.pop_back();
                size_t b = 0; while (b < v.size() && isspace((unsigned char)v[b])) b++;
                v = v.substr(b);
                bool ok = true, bv; int64_t d, t;
                if (l.kind == K_BOOL) ok = parse_bool(v, &bv);
                else if (l.kind == K_DUR) ok = parse_duration(v, &d);
                else if (l.kind == K_TIME) ok = parse_time(v, &t);
                else if (l.kind == K_INT) {
                    int lo, hi; sscanf(l.values, "%d %d", &lo, &hi);
                    char *e; long x = strtol(v.c_str(), &e, 10);
                    ok = !v.empty() && !*e && x >= lo && x <= hi;
                } else ok = strstr(l.values, ("|" + v + "|").c_str()) != nullptr;
                if (!ok) return SCHED_E_INVALIDVALUE;
                k->text = v;   /* bug: read with its blanks later, where it was no value: a disabled task ran, a StartBoundary never came */
                break;
            }
        } else if (HRESULT hr = check_leaves(k, false)) return hr;
    }
    return S_OK;
}
} // namespace

HRESULT check_task(Node *task)
{
    if (task->name != "Task") return SCHED_E_UNEXPECTEDNODE;
    const std::string *ns = attr(task, "xmlns");
    if (!ns || *ns != TASK_NS) return SCHED_E_NAMESPACE;
    for (Node *k : task->kids) if (!in(task_kids, k->name)) return SCHED_E_UNEXPECTEDNODE;
    if (Node *t = find(task, "Triggers"))
        for (Node *k : t->kids) if (!in(trigger_names, k->name)) return SCHED_E_UNEXPECTEDNODE;
    Node *a = find(task, "Actions");
    if (!a) return SCHED_E_MISSINGNODE;
    int actions = 0;
    for (Node *k : a->kids) { if (!in(action_names, k->name)) return SCHED_E_UNEXPECTEDNODE; actions++; }
    if (!actions) return SCHED_E_MISSINGNODE;
    if (actions > 32) return (HRESULT)0x8004131D;   /* SCHED_E_TOO_MANY_NODES */
    for (Node *k : a->kids) if (k->name == "Exec" && !has(k, "Command")) return SCHED_E_MISSINGNODE;
    for (Node *k : task->kids) {
        if (k->name == "Data") continue;
        if (HRESULT hr = check_leaves(k, false)) return hr;
    }
    return S_OK;
}

HRESULT parse_task(const std::string &xml, Node **out)
{
    Node *root = nullptr;
    if (HRESULT hr = parse_doc(xml, &root)) return hr;
    if (HRESULT hr = check_task(root)) { node_unref(root); return hr; }
    *out = root;
    return S_OK;
}
HRESULT parse_fragment(const std::string &xml, const char *root_name, Node **out)
{
    Node *root = nullptr;
    if (HRESULT hr = parse_doc(xml, &root)) return hr;
    if (root->name != root_name) { node_unref(root); return SCHED_E_UNEXPECTEDNODE; }
    if (HRESULT hr = check_leaves(root, false)) { node_unref(root); return hr; }
    *out = root;
    return S_OK;
}

/* ------------------------------------------------------------------ triggers */

int trigger_type(const Node *t)
{
    const std::string &n = t->name;
    if (n == "TimeTrigger") return TT_TIME;
    if (n == "BootTrigger") return TT_BOOT;
    if (n == "LogonTrigger") return TT_LOGON;
    if (n == "IdleTrigger") return TT_IDLE;
    if (n == "RegistrationTrigger") return TT_REGISTRATION;
    if (n == "EventTrigger") return TT_EVENT;
    if (n == "SessionStateChangeTrigger") return TT_SESSION;
    if (n == "CalendarTrigger") {
        for (const Node *k : t->kids) {
            if (k->name == "ScheduleByWeek") return TT_WEEKLY;
            if (k->name == "ScheduleByMonth") return TT_MONTHLY;
            if (k->name == "ScheduleByMonthDayOfWeek") return TT_MONTHLYDOW;
        }
        return TT_DAILY;
    }
    return TT_CUSTOM;
}

static int64_t day_number(int64_t t)
{
    struct tm tm;
    return tt_localtime64(t, &tm) ? day_of(tm) : 0;
}
/* the local wall-clock time `hms` (seconds of the day) on day number d */
static int64_t at_day(int64_t d, int hms)
{
    int64_t y; int m, day;
    tt_civil_from_days(d, &y, &m, &day);
    return wall_time((int)y, m, day, hms / 3600, hms / 60 % 60, hms % 60);
}

int64_t next_fire(Node *t, int64_t after, bool starts_only, bool disabled)
{
    bool on = true;
    if (Node *e = find(t, "Enabled"); e && !disabled) parse_bool(e->text, &on);
    int64_t start, end = TS_NEVER;
    if (!on || !parse_time(text(t, "StartBoundary"), &start)) return TS_NEVER;
    if (has(t, "EndBoundary") && !parse_time(text(t, "EndBoundary"), &end)) end = TS_NEVER;
    int64_t iv = 0, dur = 0;
    if (Node *r = find(t, "Repetition")) {
        if (!parse_duration(text(r, "Interval"), &iv) || iv < 60) iv = 0;
        if (!parse_duration(text(r, "Duration"), &dur)) dur = 0;
    }
    if (starts_only) iv = 0;
    /* the first time of one start's series after `after` */
    auto series = [&](int64_t a) -> int64_t {
        if (a > after) return a;
        if (!iv) return TS_NEVER;
        int64_t diff = 0, step = 0, x = 0;
        if (__builtin_sub_overflow(after, a, &diff)) return TS_NEVER;
        int64_t k = diff / iv + 1;
        if (__builtin_mul_overflow(k, iv, &step) || __builtin_add_overflow(a, step, &x)) return TS_NEVER;
        if (dur) {
            int64_t lim = 0;
            if (!__builtin_add_overflow(a, dur, &lim) && x >= lim) return TS_NEVER;
        }
        return x;
    };
    int type = trigger_type(t);
    int64_t best = TS_NEVER;
    if (type == TT_TIME) best = series(start);
    else if (type == TT_DAILY || type == TT_WEEKLY) {
        struct tm st;
        if (!tt_localtime64(start, &st)) return TS_NEVER;
        int hms = st.tm_hour * 3600 + st.tm_min * 60 + st.tm_sec;
        int64_t d0 = day_number(start), da = day_number(after);
        int64_t every = 1;
        int mask = 0;
        if (type == TT_DAILY) every = strtoll(text(t, "ScheduleByDay/DaysInterval", "1").c_str(), nullptr, 10);
        else {
            every = strtoll(text(t, "ScheduleByWeek/WeeksInterval", "1").c_str(), nullptr, 10);
            static const char *const names[] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
            for (int i = 0; i < 7; i++) if (has(t, std::string("ScheduleByWeek/DaysOfWeek/") + names[i])) mask |= 1 << i;
            if (!mask) mask = 1 << st.tm_wday;
        }
        if (every < 1) every = 1;
        if (every > 36600) every = 36600;
        constexpr int64_t kMaxBack = 366 * 8 + 2;
        int64_t step_days = type == TT_DAILY ? every : 7 * every;
        int64_t back = (dur ? std::min<int64_t>(dur / 86400 + 2, kMaxBack) : step_days) + 1;
        /* without repetitions an earlier day matters only where a late time in a clock change's gap falls on the next day */
        if (!iv) back = hms >= 20 * 3600;
        int64_t first = std::max(d0, da - back), sunday0 = d0 - st.tm_wday;
        for (int64_t d = first; d <= std::max(da, d0) + 7 * every + 1; d++) {
            if (type == TT_DAILY) { if ((d - d0) % every) continue; }
            else {
                int wd = (int)(((d - sunday0) % 7 + 7) % 7);
                if (!(mask & (1 << wd)) || ((d - sunday0) / 7) % every) continue;
            }
            int64_t a = at_day(d, hms);
            if (a < start) continue;
            best = std::min(best, series(a));
            if (best != TS_NEVER && a > after) break;   /* later starts only come later */
        }
    }
    else if (type == TT_MONTHLY || type == TT_MONTHLYDOW) {   /* M5 */
        static const char *const months[] = { "January", "February", "March", "April", "May", "June", "July", "August", "September",
                                              "October", "November", "December" };
        static const char *const names[] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
        struct tm st;
        if (!tt_localtime64(start, &st)) return TS_NEVER;
        int hms = st.tm_hour * 3600 + st.tm_min * 60 + st.tm_sec;
        std::string by = type == TT_MONTHLY ? "ScheduleByMonth/" : "ScheduleByMonthDayOfWeek/";
        int mmask = 0, wmask = 0, dow = 0;
        uint32_t dmask = 0;
        bool last = false;
        for (int i = 0; i < 12; i++) if (has(t, by + "Months/" + months[i])) mmask |= 1 << i;
        if (!mmask) mmask = 0xFFF;
        if (type == TT_MONTHLY) {
            if (Node *dm = find(t, "ScheduleByMonth/DaysOfMonth"))
                for (Node *k : dm->kids) {
                    if (k->name != "Day") continue;
                    int d = atoi(k->text.c_str());
                    if (k->text == "Last") last = true; else if (d >= 1 && d <= 31) dmask |= 1u << d;
                }
            if (!dmask && !last) dmask = 1u << st.tm_mday;
        } else {
            if (Node *w = find(t, "ScheduleByMonthDayOfWeek/Weeks"))
                for (Node *k : w->kids) {
                    if (k->name != "Week") continue;
                    int x = atoi(k->text.c_str());
                    if (k->text == "Last") last = true; else if (x >= 1 && x <= 4) wmask |= 1 << x;
                }
            if (!wmask && !last) wmask = 0x1E;
            for (int i = 0; i < 7; i++) if (has(t, by + "DaysOfWeek/" + names[i])) dow |= 1 << i;
            if (!dow) dow = 1 << st.tm_wday;
        }
        constexpr int64_t kMaxBack = 366 * 8 + 2;
        int64_t d0 = day_number(start), da = day_number(after);
        auto day_hit = [&](int64_t d, int *mon_out, int *mday_out, int *dim_out) {
            int64_t year; int mon, mday, wday = (int)(((d + 4) % 7 + 7) % 7);   /* (day 0 was a Thursday) */
            tt_civil_from_days(d, &year, &mon, &mday);
            int dim = tt_days_in_month(year, mon);
            *mon_out = mon; *mday_out = mday; *dim_out = dim;
            if (!(mmask & (1 << (mon - 1)))) return -1;
            /* a day the month does not have (31 in a 30-day month) is skipped, as on Windows; Last is the month's last */
            if (type == TT_MONTHLY) return ((dmask & (1u << mday)) || (last && mday == dim)) ? 1 : 0;
            int wk = (mday - 1) / 7 + 1;
            return ((dow & (1 << wday)) && ((wk <= 4 && (wmask & (1 << wk))) || (last && mday + 7 > dim))) ? 1 : 0;
        };
        /* TS-1: with indefinite repetition (iv && !dur), scan backward to the most recent prior occurrence
         * (at most kMaxBack days — 8 years covers 29 February across non-leap century years). */
        if (iv && !dur) {
            for (int64_t d = da, lim = std::max(d0, da - kMaxBack); d >= lim; d--) {
                int mon, mday, dim;
                int h = day_hit(d, &mon, &mday, &dim);
                if (h < 0) { d -= mday - 1; continue; }
                if (!h) continue;
                int64_t a = at_day(d, hms);
                if (a < start) continue;
                best = std::min(best, series(a));
                if (a <= after) break;
            }
        }
        int64_t back = !iv || !dur ? (hms >= 20 * 3600) : std::min<int64_t>(dur / 86400 + 2, kMaxBack) + 1;
        /* a day that exists only every 4 years (29 February) is within 8 */
        for (int64_t d = std::max(d0, da - back); d <= std::max(da, d0) + 366 * 8 + 1; d++) {
            int mon, mday, dim;
            int h = day_hit(d, &mon, &mday, &dim);
            if (h < 0) { d += dim - mday; continue; }   /* (the rest of the month) */
            if (!h) continue;
            int64_t a = at_day(d, hms);
            if (a < start) continue;
            best = std::min(best, series(a));
            if (best != TS_NEVER && a > after) break;
        }
    }
    if (best > end) return TS_NEVER;
    return best;
}

/* ------------------------------------------------------------------ the store */

std::string tasks_dir(void)
{
    char *b = (char *)malloc(PATH_MAX);   /* the prefix's case: Wine names it system32/tasks (audit 11.1: no Tasks beside it) */
    if (!b) return {};
    std::string d = tt_prefix_path(b, PATH_MAX, NULL, "drive_c/windows/system32/Tasks");
    free(b);
    if (d.empty()) return d;   /* too long: no store, never a path from the host's root (review 220 L1) */
    mkdir(d.c_str(), 0755);
    return d;
}
std::string state_dir(const char *sub)
{
    std::string d = std::string(tt_prefix) + "/tasksched";
    mkdir(d.c_str(), 0755);
    if (sub && *sub) { d += "/"; d += sub; mkdir(d.c_str(), 0755); }
    return d;
}

HRESULT split_path(const std::string &base, const std::string &path, std::vector<std::string> *parts)
{
    parts->clear();
    std::string full = path;
    if (full.empty() || full[0] != '\\') {
        if (base.size() > 1) full = base + "\\" + full;
        else full = "\\" + full;
    }
    size_t s = 1;
    if (full == "\\") return S_OK;
    while (s <= full.size()) {
        size_t e = full.find('\\', s);
        if (e == std::string::npos) e = full.size();
        std::string c = full.substr(s, e - s);
        if (c.empty() || c == "." || c == ".." || c.find_first_of("/:*?\"<>|") != std::string::npos) return TS_HR_WIN32(123);   /* ERROR_INVALID_NAME */
        for (unsigned char ch : c) if (ch < 32) return TS_HR_WIN32(123);
        if (c.size() > 238) return TS_HR_WIN32(206);   /* ERROR_FILENAME_EXCED_RANGE */
        parts->push_back(c);
        s = e + 1;
        if (e == full.size()) break;
        if (e + 1 == full.size()) return TS_HR_WIN32(123);   /* a trailing backslash */
    }
    return S_OK;
}
std::string join_path(const std::vector<std::string> &parts)
{
    if (parts.empty()) return "\\";
    std::string r;
    for (auto &p : parts) r += "\\" + p;
    return r;
}
std::string host_path(std::vector<std::string> &parts, bool *is_dir)
{
    std::string p = tasks_dir();
    *is_dir = true;
    if (p.empty()) return "";
    for (size_t i = 0; i < parts.size(); i++) {
        DIR *d = opendir(p.c_str());
        if (!d) return "";
        std::string match;
        while (dirent *e = readdir(d)) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            if (!strcasecmp(e->d_name, parts[i].c_str())) { match = e->d_name; if (match == parts[i]) break; }
        }
        closedir(d);
        if (match.empty()) return "";
        parts[i] = match;
        p += "/" + match;
        struct stat st;   /* H5: a symlink in the store is no task or folder (it may point anywhere on the host) */
        if (lstat(p.c_str(), &st) || !(S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) return "";
        *is_dir = S_ISDIR(st.st_mode);
        if (!*is_dir && i + 1 < parts.size()) return "";
    }
    return p;
}
/* a regular file, not through a symlink (H5; a FIFO would block) */
static bool read_all(const std::string &p, std::vector<uint8_t> *out)
{
    return tt_read_regular_file(p.c_str(), *out, SIZE_MAX, true);
}
static bool write_atomic(const std::string &path, const void *data, size_t n)
{
    return tt_write_file_atomic(path.c_str(), data, n, 0644, true);
}
/* a task file of the store: its tree once it is a valid task (H5: a file dropped by hand without the task namespace or
 * with bad values never runs); a bad file is logged once per process */
/* a hash of a task file: FNV-1a 64 over its bytes and its length (tamper detection as Windows' SHA-256 task hash; the
 * state file holding it is the user's as well, so this is Windows' behaviour, not a boundary) */
static std::string hash_bytes(const std::vector<uint8_t> &b)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint8_t c : b) { h ^= c; h *= 0x100000001b3ull; }
    char out[40];
    snprintf(out, sizeof out, "%016llx-%zx", (unsigned long long)h, b.size());
    return out;
}
/* the task path ("\A\B") of a file of the store */
static std::string task_path_of(const std::string &host)
{
    std::string root = tasks_dir(), p = host.compare(0, root.size(), root) ? host : host.substr(root.size());
    for (char &c : p) if (c == '/') c = '\\';
    if (p.empty() || p[0] != '\\') p = "\\" + p;
    return p;
}
HRESULT load_task(const std::string &host, Node **out)
{
    std::vector<uint8_t> b;
    struct stat st;
    if (lstat(host.c_str(), &st)) return TS_HR_WIN32(2);
    HRESULT hr = !S_ISREG(st.st_mode) ? SCHED_E_MALFORMEDXML : S_OK;
    if (!hr && !read_all(host, &b)) return errno == ENOMEM ? E_OUTOFMEMORY : TS_HR_WIN32(2);
    /* as Windows: a task whose file was changed outside the scheduler (its hash is not the one recorded when it was
     * registered or changed) is refused, SCHED_E_INVALID_TASK_HASH, and never runs (nor elevated) */
    if (!hr) {
        TaskState st = load_state(task_path_of(host));
        std::string have = hash_bytes(b);
        if (!st.hash.empty() && st.hash != have && st.hash_prev != have) hr = SCHED_E_INVALID_TASK_HASH;
    }
    Node *root = nullptr;
    if (!hr) {
        std::string xml;
        if (!utf16_file_to_utf8(b, &xml)) return E_OUTOFMEMORY;
        hr = parse_doc(xml, &root);
    }
    if (!hr && (hr = check_task(root))) { node_unref(root); root = nullptr; }
    if (hr) {
        static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
        static std::vector<std::string> *logged;
        tt::ScopedLock g(l);
        if (!logged) logged = new (std::nothrow) std::vector<std::string>;
        if (logged && std::find(logged->begin(), logged->end(), host) == logged->end() && logged->size() < 256) {
            logged->push_back(host);
            tt_log("Task Scheduler: %s is not a valid task (%#x), skipped\n", host.c_str(), (unsigned)hr);
        }
        return hr;
    }
    *out = root;
    return S_OK;
}
bool save_task(const std::string &host, Node *task)
{
    std::string x = write_xml(task);
    if (x.empty()) return false;
    WCHAR *w = tt_u2w(x.c_str(), -1);
    if (!w) return false;
    size_t n = tt_wcslen(w);
    size_t bsz = 0;
    std::vector<uint8_t> b;
    if (!tt::checked_mul(n, (size_t)2, &bsz) || !tt::checked_add(bsz, (size_t)2, &bsz) ||
        bsz > b.max_size() || !tt::try_alloc_probe(bsz)) {
        free(w);
        return false;
    }
    b.reserve(bsz);
    b.push_back(0xFF); b.push_back(0xFE);
    for (size_t i = 0; i < n; i++) { b.push_back((uint8_t)(w[i] & 0xFF)); b.push_back((uint8_t)(w[i] >> 8)); }
    free(w);
    /* its hash (load_task refuses a file changed elsewhere), written first with the old one kept beside it: a crash or
     * a reader between the two writes sees the old file still accepted, never a file without its hash (review 168 L4) */
    std::string tp = task_path_of(host);
    StateLock lk;
    if (lk.fd < 0) return false;
    TaskState st = load_state(tp);
    st.hash_prev = st.hash; st.hash = hash_bytes(b);
    if (!save_state(tp, st)) return false;
    if (!write_atomic(host, b.data(), b.size())) { st.hash = st.hash_prev; st.hash_prev.clear(); save_state(tp, st); return false; }
    st.hash_prev.clear();
    return save_state(tp, st);
}
void list_dir(const std::string &host, std::vector<std::string> *dirs, std::vector<std::string> *files)
{
    DIR *d = opendir(host.c_str());
    if (!d) return;
    while (dirent *e = readdir(d)) {
        if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
        if (strstr(e->d_name, ".tt-")) continue;   /* a file being written */
        struct stat st;   /* H5: lstat, symlinks are neither (a link to Z:\ walked the host; a cycle never ended) */
        if (lstat((host + "/" + e->d_name).c_str(), &st)) continue;
        if (S_ISDIR(st.st_mode)) { if (dirs) dirs->push_back(e->d_name); }
        else if (S_ISREG(st.st_mode) && files) files->push_back(e->d_name);
    }
    closedir(d);
    auto ci = [](const std::string &a, const std::string &b) { return strcasecmp(a.c_str(), b.c_str()) < 0; };
    if (dirs) std::sort(dirs->begin(), dirs->end(), ci);
    if (files) std::sort(files->begin(), files->end(), ci);
}

/* a task path as a file name of the state directory (case-insensitive, as task names are);
 * long encoded paths are truncated and suffixed with '~' + SHA-256 hex so they stay well under NAME_MAX */
static std::string key(const std::string &path)
{
    std::string k;
    for (unsigned char c : path) {
        c = (unsigned char)tt_ascii_tolower(c);
        bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (alnum || c == '-' || c == '_' || c == ' ') k += (char)c;
        else { char b[4]; snprintf(b, sizeof b, "%%%02X", c); k += b; }
    }
    if (k.size() > 160) {
        uint8_t h[SHA256_DIGEST_LENGTH];
        SHA256((const uint8_t *)k.data(), k.size(), h);
        char hex[SHA256_DIGEST_LENGTH * 2 + 1];
        for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) snprintf(hex + i * 2, 3, "%02x", h[i]);
        k.resize(95);
        k += '~';
        k += hex;
    }
    return k;
}
TaskState load_state(const std::string &path)
{
    TaskState s;
    std::string text;
    if (!tt_read_regular_file((state_dir("state") + "/" + key(path)).c_str(), text, SIZE_MAX, false)) return s;
    for (size_t pos = 0; pos < text.size();) {
        size_t nl = text.find('\n', pos);
        size_t end = (nl == std::string::npos) ? text.size() : nl;
        size_t len = end - pos;
        while (len > 0 && (text[pos + len - 1] == '\n' || text[pos + len - 1] == '\r')) len--;
        std::string l(text.data() + pos, len);
        if (!l.compare(0, 8, "lastrun=")) s.last_run = strtoll(l.c_str() + 8, nullptr, 10);
        else if (!l.compare(0, 7, "result=")) s.result = (HRESULT)strtoul(l.c_str() + 7, nullptr, 16);
        else if (!l.compare(0, 7, "missed=")) s.missed = atol(l.c_str() + 7);
        else if (!l.compare(0, 3, "sd=")) s.sd = l.substr(3);
        else if (!l.compare(0, 9, "elevated=")) s.elevated = l[9] == '1';
        else if (!l.compare(0, 11, "registered=")) s.registered = strtoll(l.c_str() + 11, nullptr, 10);
        else if (!l.compare(0, 5, "hash=")) s.hash = l.substr(5);
        else if (!l.compare(0, 9, "hashprev=")) s.hash_prev = l.substr(9);
        pos = (nl == std::string::npos) ? text.size() : nl + 1;
    }
    return s;
}
bool save_state(const std::string &path, const TaskState &s)
{
    if (s.sd.find('\n') != std::string::npos || s.sd.find('\r') != std::string::npos || s.sd.find('\0') != std::string::npos) return false;
    char b[192];
    snprintf(b, sizeof b, "lastrun=%lld\nresult=%08x\nmissed=%ld\nelevated=%d\nregistered=%lld\n", (long long)s.last_run, (unsigned)s.result, (long)s.missed,
             s.elevated ? 1 : 0, (long long)s.registered);
    std::string d = std::string(b) + "sd=" + s.sd + "\n" + (s.hash.empty() ? "" : "hash=" + s.hash + "\n") + (s.hash_prev.empty() ? "" : "hashprev=" + s.hash_prev + "\n");
    return write_atomic(state_dir("state") + "/" + key(path), d.data(), d.size());
}
StateLock::StateLock() : fd(tt_open_eintr((state_dir("state") + "/.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600))
{
    if (fd >= 0 && tt_flock_lock_ns_for(fd, LOCK_EX, 1000) != 0) { close(fd); fd = -1; }
}
StateLock::~StateLock() { if (fd >= 0) tt_flock_close_ns(fd); }
void drop_state(const std::string &path) { unlink((state_dir("state") + "/" + key(path)).c_str()); }
std::string folder_sd(const std::string &path)
{
    std::vector<uint8_t> b;
    if (!read_all(state_dir("folders") + "/" + key(path), &b)) return "";
    std::string s(b.begin(), b.end());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}
bool set_folder_sd(const std::string &path, const std::string &sddl)
{
    if (sddl.find('\n') != std::string::npos || sddl.find('\r') != std::string::npos || sddl.find('\0') != std::string::npos) return false;
    std::string f = state_dir("folders") + "/" + key(path);
    if (sddl.empty()) { unlink(f.c_str()); return true; }
    return write_atomic(f, sddl.data(), sddl.size());
}

std::vector<Instance> instances(const std::string &path)
{
    std::vector<Instance> r;
    if (!engine_pid()) return r;   /* records of a scheduler that is gone are stale */
    std::string d = state_dir("run");
    DIR *dir = opendir(d.c_str());
    if (!dir) return r;
    std::string text;
    while (dirent *e = readdir(dir)) {
        if (e->d_name[0] != '{') continue;
        if (!tt_read_regular_file((d + "/" + e->d_name).c_str(), text, SIZE_MAX, false)) continue;
        Instance in; in.guid = e->d_name;
        for (size_t pos = 0; pos < text.size();) {
            size_t nl = text.find('\n', pos);
            size_t end = (nl == std::string::npos) ? text.size() : nl;
            size_t len = end - pos;
            while (len > 0 && (text[pos + len - 1] == '\n' || text[pos + len - 1] == '\r')) len--;
            std::string l(text.data() + pos, len);
            if (!l.compare(0, 5, "path=")) in.path = l.substr(5);
            else if (!l.compare(0, 4, "pid=")) in.pid = (DWORD)strtoul(l.c_str() + 4, nullptr, 10);
            else if (!l.compare(0, 6, "start=")) in.start = strtoll(l.c_str() + 6, nullptr, 10);
            else if (!l.compare(0, 7, "action=")) in.action = l.substr(7);
            pos = (nl == std::string::npos) ? text.size() : nl + 1;
        }
        if (!in.path.empty() && (path.empty() || !strcasecmp(path.c_str(), in.path.c_str()))) r.push_back(in);
    }
    closedir(dir);
    std::sort(r.begin(), r.end(), [](const Instance &a, const Instance &b) { return a.start < b.start || (a.start == b.start && a.guid < b.guid); });
    return r;
}

static void walk(const std::string &host, std::vector<std::string> &parts, std::vector<std::pair<std::string, Node *>> *out)
{
    if (parts.size() >= 32) return;   /* H5 (Windows' paths end far earlier) */
    std::vector<std::string> dirs, files;
    list_dir(host, &dirs, &files);
    for (auto &f : files) {
        Node *t;
        if (load_task(host + "/" + f, &t)) continue;
        parts.push_back(f);
        out->emplace_back(join_path(parts), t);
        parts.pop_back();
    }
    for (auto &d : dirs) { parts.push_back(d); walk(host + "/" + d, parts, out); parts.pop_back(); }
}
void all_tasks(std::vector<std::pair<std::string, Node *>> *out)
{
    std::vector<std::string> parts;
    std::string root = tasks_dir();
    if (!root.empty()) walk(root, parts, out);
}

bool watched_trigger(Node *task)
{
    bool on = true;
    if (Node *e = find(task, "Settings/Enabled")) parse_bool(e->text, &on);
    if (!on) return false;
    if (Node *tr = find(task, "Triggers"))
        for (Node *k : tr->kids) {
            int t = trigger_type(k);
            bool kon = true;
            if (Node *e = find(k, "Enabled")) parse_bool(e->text, &kon);
            if (kon && (t == TT_TIME || t == TT_DAILY || t == TT_WEEKLY || t == TT_MONTHLY || t == TT_MONTHLYDOW || t == TT_LOGON || t == TT_BOOT)) return true;
        }
    return false;
}
void update_armed(void)
{
    std::vector<std::pair<std::string, Node *>> all;
    all_tasks(&all);
    bool armed = false;
    for (auto &t : all) { if (!armed && watched_trigger(t.second)) armed = true; node_unref(t.second); }
    std::string f = state_dir(nullptr) + "/armed";
    if (armed) { int fd = tt_open_eintr(f.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644); if (fd >= 0) close(fd); }
    else unlink(f.c_str());
}

} // namespace ts
