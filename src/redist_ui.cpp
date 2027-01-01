/*
 * titaniasetup.exe (builtin program, src/builtin_programs.cpp): the window that shows Microsoft's runtimes
 * installing before a program starts (src/redist.cpp). The loader starts it as
 *   titania --redist-ui [--for NAME] [--failed ID REASON]... IDS PREFIX
 * (process.cpp turns that into this program in PREFIX) and waits for its exit code: 0 everything is installed
 * and the program starts, 1 not (failed or cancelled).
 *
 * It runs `titania --install-redist IDS PREFIX` with TITANIA_REDIST_PROGRESS_FD and shows that install's events
 * (src/redist.cpp, event()): one row per redistributable (its architectures; downloading with bytes, total and
 * speed, the signature check, installing with the installer's package or action, installed or failed with the
 * reason), the current step with its own bar (a marquee while an installer runs: installers report no
 * percentage), and an overall bar. A failure leaves the window open with Retry (the failed ones again, whatever
 * the per-day retry limit says: the user asked) and Cancel. --failed shows an entry as failed from the start
 * (an install that failed recently: the loader does not retry it on its own). Closing the window cancels: the
 * install is stopped (SIGTERM ends the installer it runs too) and the program does not start.
 *
 * The window is Titania's own user32/comctl32 (a Wayland toplevel), so it needs no runtime it installs itself.
 * Test hooks (TITANIA_TEST_HOOKS=1): TITANIA_REDIST_UI_TRACE=1 writes what the window shows to stderr whenever it
 * changes ("ui: ..." lines), TITANIA_REDIST_UI_ANSWER=retry,cancel,... presses those buttons in turn when the
 * window asks, TITANIA_REDIST_UI_DIE=1 kills the window (SIGKILL) when an installer starts.
 */
#include "user.h"
#include "util/k32_alloc.h"
#include "util/runtime_exe.h"
#include "util/unwind_undo.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <deque>
#include <string>
#include <vector>

extern char **environ;
bool tt_redist_describe(const char *id, std::string &label, std::string &archs, std::string &retry);   /* redist.cpp */
bool tt_wl_available(void);   /* wayland.cpp: false: no compositor, windows are headless */

namespace {

#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

/* ------------------------------------------------------------------ the model: events in, texts out */

struct Item {
    std::string id, label, archs;   /* archs: "x64,x86", "x86", "x64+x86" */
    enum { WAITING, ACTIVE, DONE, FAILED } state = WAITING;
    std::string kind, arch, text;   /* the current step */
    double cur = 0;                 /* the current installer run's part, 0..1 */
    int runs_done = 0;
    unsigned long long done = 0, total = 0, bps = 0;
    std::string versions, reason, hint;
    int runs() const { return archs.find(',') != std::string::npos ? 2 : 1; }
    double fraction() const
    {
        if (state == DONE || state == FAILED) return 1;
        return std::min(1.0, (runs_done + cur) / runs());
    }
};

bool die_at_install;
struct Model {
    std::vector<Item> items;
    std::string program;
    Item *find(const std::string &id)
    {
        for (Item &i : items) if (i.id == id) return &i;
        return nullptr;
    }
    static std::vector<std::string> split(const std::string &l)
    {
        std::vector<std::string> f;
        size_t s = 0;
        for (;;) {
            size_t t = l.find('\t', s);
            f.push_back(l.substr(s, t == std::string::npos ? std::string::npos : t - s));
            if (t == std::string::npos) return f;
            s = t + 1;
        }
    }
    /* one event line (src/redist.cpp, event()); unknown or short lines are ignored */
    void feed(const std::string &line)
    {
        std::vector<std::string> f = split(line);
        if (f.size() < 2) return;
        Item *it = find(f[1]);
        if (f[0] == "item" && f.size() >= 4) {
            if (!it) { items.push_back(Item()); it = &items.back(); }
            it->id = f[1]; it->label = f[2]; it->archs = f[3];
            it->state = Item::WAITING; it->runs_done = 0; it->cur = 0; it->kind.clear(); it->text.clear(); it->reason.clear();
            return;
        }
        if (!it) return;
        if (f[0] == "step" && f.size() >= 5) {
            it->state = Item::ACTIVE;
            const std::string &k = f[3];
            if (k == "archdone") { it->runs_done = std::min(it->runs(), it->runs_done + 1); it->cur = 0; it->kind = k; it->arch = f[2]; return; }
            if (k == "detail") { if (it->kind == "install") it->text = f[4]; return; }
            if (k == "install" && die_at_install) raise(SIGKILL);   /* test hook: the window dies mid-install */
            it->kind = k; it->arch = f[2]; it->text.clear();
            it->cur = k == "download" ? 0 : k == "cached" || k == "verify" ? 0.5 : k == "install" ? 0.6 : it->cur;
            if (k == "download") it->done = it->total = it->bps = 0;
        } else if (f[0] == "bytes" && f.size() >= 6) {
            it->done = strtoull(f[3].c_str(), nullptr, 10);
            it->total = strtoull(f[4].c_str(), nullptr, 10);
            it->bps = strtoull(f[5].c_str(), nullptr, 10);
            if (it->kind == "download" && it->total) it->cur = 0.5 * std::min(1.0, (double)it->done / (double)it->total);
        } else if (f[0] == "done") {
            it->state = Item::DONE; it->versions = f.size() > 2 ? f[2] : "";
        } else if (f[0] == "fail") {
            it->state = Item::FAILED; it->reason = f.size() > 2 ? f[2] : ""; it->hint = f.size() > 3 ? f[3] : "";
        }
    }
    static std::string mib(unsigned long long b) { char t[32]; snprintf(t, sizeof t, "%.1f", b / 1048576.0); return t; }
    std::string title(const Item &i) const
    {
        std::string a = i.archs;
        for (char &c : a) if (c == ',' || c == '+') c = ' ';
        std::string r;
        for (size_t s = 0; s < a.size();) {
            size_t e = a.find(' ', s);
            if (e == std::string::npos) e = a.size();
            if (e > s) r += (r.empty() ? "" : ", ") + a.substr(s, e - s);
            s = e + 1;
        }
        return i.label + (r.empty() ? "" : " (" + r + ")");
    }
    std::string status(const Item &i) const
    {
        switch (i.state) {
        case Item::WAITING: return "Waiting";
        case Item::DONE: return "Installed" + (i.versions.empty() ? std::string() : " (" + i.versions + ")");
        case Item::FAILED: return "Failed: " + (i.reason.empty() ? std::string("the install stopped") : i.reason) +
                                  (i.hint.empty() ? std::string() : ". Retry, or later: " + i.hint);
        default: break;
        }
        const std::string a = i.arch == "-" ? std::string() : " (" + i.arch + ")";
        if (i.kind == "wait") return "Waiting for another install in this prefix";
        if (i.kind == "download") {
            std::string s = "Downloading" + a + ": " + mib(i.done);
            if (i.total) s += " of " + mib(i.total);
            s += " MiB";
            if (i.bps) s += ", " + mib(i.bps) + " MiB/s";
            return s;
        }
        if (i.kind == "cached") return "Downloaded before" + a + ": checking it";
        if (i.kind == "verify") return "Checking the checksum and Microsoft's signature" + a;
        if (i.kind == "install") return "Installing" + a + (i.text.empty() ? std::string() : ": " + i.text);
        if (i.kind == "archdone") return "Installed" + a;
        return "Working";
    }
    int overall() const   /* per mille */
    {
        if (items.empty()) return 0;
        double s = 0;
        for (const Item &i : items) s += i.fraction();
        return (int)(1000 * s / (double)items.size() + 0.5);
    }
    const Item *active() const
    {
        for (const Item &i : items) if (i.state == Item::ACTIVE) return &i;
        return nullptr;
    }
    bool finished() const
    {
        for (const Item &i : items) if (i.state != Item::DONE && i.state != Item::FAILED) return false;
        return true;
    }
    bool all_done() const
    {
        for (const Item &i : items) if (i.state != Item::DONE) return false;
        return !items.empty();
    }
};

/* ------------------------------------------------------------------ Win32 */

struct WNDCLASSEXW_ { UINT cbSize, style; WNDPROC proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; const WCHAR *menu, *name; HICON icon_sm; };
struct LOGFONTW_ { LONG height, width, esc, orient, weight; BYTE italic, underline, strike, charset, outprec, clipprec, quality, pitch; WCHAR face[32]; };

typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
typedef HWND (WINAPI *create_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
struct Fns {
    send_t send;
    create_t create;
    BOOL (WINAPI *set_text)(HWND, const WCHAR *);
    BOOL (WINAPI *show)(HWND, int);
    BOOL (WINAPI *enable)(HWND, BOOL);
    LRESULT (WINAPI *defproc)(HWND, UINT, WPARAM, LPARAM);
    BOOL (WINAPI *destroy)(HWND);
    void (WINAPI *quit)(int);
    UINT_PTR (WINAPI *set_timer)(HWND, UINT_PTR, UINT, void *);
    BOOL (WINAPI *kill_timer)(HWND, UINT_PTR);
    BOOL (WINAPI *beep)(UINT);
};
Fns w;

enum { ID_RETRY = 4 /* IDRETRY */, ID_CANCEL = 2 /* IDCANCEL: Esc too */, T_POLL = 1, T_CLOSE = 2 };
enum : DWORD { WS_CHILD = 0x40000000, WS_VISIBLE = 0x10000000, WS_CAPTION = 0x00C00000, WS_SYSMENU = 0x00080000, WS_MINIMIZEBOX = 0x00020000,
               WS_TABSTOP = 0x00010000, BS_DEFPUSHBUTTON = 1, PBS_SMOOTH = 1, PBS_MARQUEE = 8, SS_NOPREFIX = 0x80, SS_EDITCONTROL = 0x2000,
               STYLE = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX };
enum : UINT { WM_DESTROY = 0x2, WM_CLOSE = 0x10, WM_SETFONT = 0x30, WM_COMMAND = 0x111, WM_TIMER = 0x113,
              PBM_SETPOS = 0x402, PBM_SETRANGE32 = 0x406, PBM_SETMARQUEE = 0x40A, GWL_STYLE_ = (UINT)-16 };

constexpr int W = 560, M = 16, ST_MIN = 30;   /* a status row: at least two lines */

struct Ui {
    Model model;
    std::vector<std::string> ids, failed_ids;   /* what to install; what is failed now */
    std::string prefix, self;
    HWND wnd = nullptr, header = nullptr, current = nullptr, bar_cur = nullptr, bar_all = nullptr, retry = nullptr, cancel = nullptr, overall_lbl = nullptr;
    std::vector<HWND> lbl, st;
    std::vector<int> st_h;   /* each status row's height: its wrapped text (a failure's reason and retry command) */
    HANDLE font = nullptr, bold = nullptr;
    pid_t child = -1;
    int fd = -1;
    std::string buf;
    bool marquee = false, asking = false, trace = false;
    int result = 1;
    std::deque<std::string> answers;
    std::vector<std::string> shown;   /* the trace's last texts, per line */

    void text(HWND h, const std::string &s, int trace_slot)
    {
        w.set_text(h, tt::U16(s.c_str()));
        if (!trace) return;
        if ((int)shown.size() <= trace_slot) shown.resize(trace_slot + 1);
        if (shown[trace_slot] != s) { shown[trace_slot] = s; fprintf(stderr, "ui: %s\n", s.c_str()); }
    }
    HWND child_wnd(const char *cls, const std::string &t, DWORD style, int x, int y, int cx, int cy, int id, bool b = false)
    {
        HWND h = w.create(0, tt::U16(cls), tt::U16(t.c_str()), WS_CHILD | WS_VISIBLE | style, x, y, cx, cy, wnd, (HMENU)(uintptr_t)id, nullptr, nullptr);
        if (h) w.send(h, WM_SETFONT, (WPARAM)(b ? bold : font), 0);
        return h;
    }
    void build()
    {
        typedef HANDLE (WINAPI *stock_t)(int);
        typedef int (WINAPI *getobj_t)(HANDLE, int, void *);
        typedef HANDLE (WINAPI *mkfont_t)(const LOGFONTW_ *);
        font = TT_API("gdi32", "GetStockObject", stock_t)(17 /* DEFAULT_GUI_FONT */);
        LOGFONTW_ lf = {};
        if (font && TT_API("gdi32", "GetObjectW", getobj_t)(font, sizeof lf, &lf)) { lf.weight = 700; bold = TT_API("gdi32", "CreateFontIndirectW", mkfont_t)(&lf); }
        if (!bold) bold = font;
        int n = (int)model.items.size();
        st_h.assign(n, ST_MIN);
        int ww, wh;
        frame(&ww, &wh);
        auto gsm = TT_API("user32", "GetSystemMetrics", int (WINAPI *)(int));
        int sw = gsm(0), sh = gsm(1);
        wnd = w.create(0, tt::U16("RedistSetupWindow"), tt::U16("Titania: installing Microsoft components"), STYLE,
                       sw > ww ? (sw - ww) / 2 : 0, sh > wh ? (sh - wh) / 3 : 0, ww, wh, nullptr, nullptr, nullptr, nullptr);
        if (!wnd) return;
        std::string head = model.program.empty() ? "These Microsoft components are installed into this prefix:"
                                                 : model.program + " needs these Microsoft components:";
        header = child_wnd("STATIC", head, 0, M, 12, W - 2 * M, 20, -1, true);
        if (trace) fprintf(stderr, "ui: %s\n", head.c_str());
        child_wnd("STATIC", "Downloaded from Microsoft, signature-checked and installed once; the program starts when they are installed.",
                  0, M, 34, W - 2 * M, 32, -1);
        for (int i = 0; i < n; i++) {
            lbl.push_back(child_wnd("STATIC", model.title(model.items[i]), 0, 0, 0, 0, 0, -1, true));
            st.push_back(child_wnd("STATIC", model.status(model.items[i]), SS_NOPREFIX | SS_EDITCONTROL, 0, 0, 0, 0, -1));
        }
        current = child_wnd("STATIC", "", 0, 0, 0, 0, 0, -1);
        bar_cur = child_wnd("msctls_progress32", "", PBS_SMOOTH, 0, 0, 0, 0, -1);
        overall_lbl = child_wnd("STATIC", "Overall", 0, 0, 0, 0, 0, -1);
        bar_all = child_wnd("msctls_progress32", "", PBS_SMOOTH, 0, 0, 0, 0, -1);
        w.send(bar_cur, PBM_SETRANGE32, 0, 1000);
        w.send(bar_all, PBM_SETRANGE32, 0, 1000);
        retry = child_wnd("BUTTON", "&Retry", WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 0, 0, 0, ID_RETRY);
        cancel = child_wnd("BUTTON", "Cancel", WS_TABSTOP, 0, 0, 0, 0, ID_CANCEL);
        w.show(retry, 0);
        layout(false);
        w.show(wnd, 1 /* SW_SHOWNORMAL */);
        TT_API("user32", "SetForegroundWindow", BOOL (WINAPI *)(HWND))(wnd);
    }
    /* the window's size for the current rows (client height: the rows, the two bars, the buttons) */
    int client_h() const
    {
        int h = 74;
        for (int x : st_h) h += 18 + x + 2;
        return h + 6 + 46 + 46 + 26 + M;
    }
    void frame(int *ww, int *wh) const
    {
        RECT r = { 0, 0, W, client_h() };
        TT_API("user32", "AdjustWindowRectEx", BOOL (WINAPI *)(RECT *, DWORD, BOOL, DWORD))(&r, STYLE, FALSE, 0);
        *ww = r.right - r.left; *wh = r.bottom - r.top;
    }
    void layout(bool resize)
    {
        typedef BOOL (WINAPI *move_t)(HWND, int, int, int, int, BOOL);
        move_t mv = TT_API("user32", "MoveWindow", move_t);
        int y = 74;
        for (size_t i = 0; i < st.size(); i++) {
            mv(lbl[i], M, y, W - 2 * M, 18, TRUE);
            mv(st[i], M + 14, y + 18, W - 2 * M - 14, st_h[i], TRUE);
            y += 18 + st_h[i] + 2;
        }
        int y_cur = y + 6, y_all = y_cur + 46, y_btn = y_all + 46;
        mv(current, M, y_cur, W - 2 * M, 18, TRUE);
        mv(bar_cur, M, y_cur + 20, W - 2 * M, 16, TRUE);
        mv(overall_lbl, M, y_all, W - 2 * M, 18, TRUE);
        mv(bar_all, M, y_all + 20, W - 2 * M, 16, TRUE);
        mv(retry, W - M - 2 * 96 - 8, y_btn, 96, 26, TRUE);
        mv(cancel, W - M - 96, y_btn, 96, 26, TRUE);
        if (resize) {
            int ww, wh;
            frame(&ww, &wh);
            TT_API("user32", "SetWindowPos", BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT))(wnd, nullptr, 0, 0, ww, wh, 0x16 /* SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE */);
        }
        if (trace) {
            std::string t = "ui: layout:";
            for (int x : st_h) t += " " + std::to_string(x);
            fprintf(stderr, "%s\n", t.c_str());
        }
    }
    /* the height status row i needs for s (as the STATIC draws it: word-wrapped, no prefix) */
    int measure(size_t i, const std::string &s)
    {
        typedef HANDLE (WINAPI *getdc_t)(HWND);
        typedef HANDLE (WINAPI *select_t)(HANDLE, HANDLE);
        HANDLE dc = TT_API("user32", "GetDC", getdc_t)(st[i]);
        if (!dc) return st_h[i];
        auto sel = TT_API("gdi32", "SelectObject", select_t);
        HANDLE old = sel(dc, font);
        RECT r = { 0, 0, W - 2 * M - 14, 0 };
        tt::U16 wu(s.c_str());
        int h = wu.c_str() ? TT_API("user32", "DrawTextW", int (WINAPI *)(HANDLE, const WCHAR *, int, RECT *, UINT))(dc, wu.c_str(), -1, &r,
                    0x10 | 0x40 | 0x400 | 0x800 | 0x2000 /* DT_WORDBREAK|DT_EXPANDTABS|DT_CALCRECT|DT_NOPREFIX|DT_EDITCONTROL */) : 0;
        sel(dc, old);
        TT_API("user32", "ReleaseDC", int (WINAPI *)(HWND, HANDLE))(st[i], dc);
        return h > 0 && r.bottom + 2 > ST_MIN ? r.bottom + 2 : ST_MIN;
    }
    void set_marquee(bool on)
    {
        if (on == marquee) return;
        marquee = on;
        typedef LONG_PTR (WINAPI *setlong_t)(HWND, int, LONG_PTR);
        typedef LONG_PTR (WINAPI *getlong_t)(HWND, int);
        LONG_PTR s = TT_API("user32", "GetWindowLongPtrW", getlong_t)(bar_cur, -16);
        TT_API("user32", "SetWindowLongPtrW", setlong_t)(bar_cur, -16, on ? (s | PBS_MARQUEE) : (s & ~(LONG_PTR)PBS_MARQUEE));
        w.send(bar_cur, PBM_SETMARQUEE, on, 40);
    }
    void refresh()
    {
        bool grew = false;
        for (size_t i = 0; i < model.items.size() && i < st.size(); i++) {
            std::string s = model.status(model.items[i]);
            text(lbl[i], model.title(model.items[i]), (int)(2 * i));
            text(st[i], s, (int)(2 * i + 1));
            int h = measure(i, s);
            if (h > st_h[i]) { st_h[i] = h; grew = true; }   /* only grows: a window that shrinks back and forth jumps */
        }
        if (grew) layout(true);
        int slot = (int)(2 * model.items.size());
        const Item *a = model.active();
        if (a) {
            text(current, model.title(*a) + ": " + model.status(*a), slot);
            bool inst = a->kind == "install" || a->kind == "wait" || (a->kind == "download" && !a->total);
            set_marquee(inst);
            if (!inst) w.send(bar_cur, PBM_SETPOS, (WPARAM)(1000 * (a->kind == "download" ? 2 * a->cur : 1)), 0);
        } else {
            set_marquee(false);
            w.send(bar_cur, PBM_SETPOS, model.finished() ? 1000 : 0, 0);
            text(current, model.all_done() ? "Done: " + (model.program.empty() ? std::string("finished") : "starting " + model.program)
                          : model.finished() ? "Not everything could be installed" : "Starting", slot);
        }
        int o = model.overall();
        w.send(bar_all, PBM_SETPOS, (WPARAM)o, 0);
        char t[48]; snprintf(t, sizeof t, "Overall: %d%%", o / 10);
        text(overall_lbl, t, slot + 1);
    }
    bool spawn(const std::vector<std::string> &which)
    {
        int p[2];
        if (pipe2(p, O_CLOEXEC)) return false;
        std::string list;
        for (const std::string &i : which) list += (list.empty() ? "" : ",") + i;
        std::vector<std::string> env;
        for (char **e = environ; *e; e++)
            if (strncmp(*e, "TITANIA_SPAWN_FD=", 17) && strncmp(*e, "TITANIA_RAW_ARGS=", 17) && strncmp(*e, "TITANIA_REDIST_PROGRESS_FD=", 27)) env.push_back(*e);
        env.push_back("TITANIA_REDIST_PROGRESS_FD=3");
        std::vector<char *> ev;
        for (std::string &e : env) ev.push_back(&e[0]);
        ev.push_back(nullptr);
        std::string a0 = self, a1 = "--install-redist";
        char *argv[] = { &a0[0], &a1[0], &list[0], &prefix[0], nullptr };
        posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
        posix_spawn_file_actions_adddup2(&fa, p[1], 3);
        posix_spawn_file_actions_addclosefrom_np(&fa, 4);
        posix_spawnattr_t at; posix_spawnattr_init(&at);
        sigset_t none; sigemptyset(&none);
        sigset_t def; sigemptyset(&def); sigaddset(&def, SIGINT); sigaddset(&def, SIGTERM);   /* not SIGPIPE: review 120 H2 */
        posix_spawnattr_setsigmask(&at, &none);
        posix_spawnattr_setsigdefault(&at, &def);
        posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
        pid_t pid;
        int r = posix_spawn(&pid, self.c_str(), &fa, &at, argv, ev.data());
        posix_spawn_file_actions_destroy(&fa);
        posix_spawnattr_destroy(&at);
        close(p[1]);
        if (r) { close(p[0]); return false; }
        fcntl(p[0], F_SETFL, O_NONBLOCK);
        fd = p[0]; child = pid; buf.clear();
        return true;
    }
    void stop_child()
    {
        if (child <= 0) return;
        kill(child, SIGTERM);   /* fg_stop (src/redist.cpp): ends the installer or download with it */
        int st;
        while (waitpid(child, &st, 0) < 0 && errno == EINTR) {}
        child = -1;
        if (fd >= 0) { close(fd); fd = -1; }
    }
    void ask()   /* something failed: Retry or Cancel */
    {
        asking = true;
        w.show(retry, 5 /* SW_SHOW */);
        w.set_text(cancel, tt::U16("Cancel"));
        w.beep(0x10);
        if (trace) fprintf(stderr, "ui: asking: Retry or Cancel\n");
        if (!answers.empty()) {
            std::string a = std::move(answers.front());
            answers.pop_front();
            TT_API("user32", "PostMessageW", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(wnd, WM_COMMAND, a == "retry" ? ID_RETRY : ID_CANCEL, 0);
        }
    }
    void finish_run(int status)
    {
        child = -1;
        if (fd >= 0) { close(fd); fd = -1; }
        int rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
        for (Item &i : model.items)
            if (i.state != Item::DONE && i.state != Item::FAILED) {
                i.state = Item::FAILED;
                i.reason = "the install stopped (exit code " + std::to_string(rc) + ")";
            }
        if (model.items.empty()) {   /* nothing said what it installs: it could not start */
            for (const std::string &id : ids) { Item it; it.id = it.label = id; it.archs = ""; it.state = Item::FAILED; it.reason = "the install could not start (exit code " + std::to_string(rc) + ")"; model.items.push_back(it); }
        }
        refresh();
        failed_ids.clear();
        for (const Item &i : model.items) if (i.state == Item::FAILED) failed_ids.push_back(i.id);
        if (failed_ids.empty()) {
            result = 0;
            w.enable(cancel, FALSE);
            w.set_timer(wnd, T_CLOSE, 700, nullptr);   /* "Done" stays readable a moment */
        } else ask();
    }
    void poll_child()
    {
        char b[2048];
        if (fd >= 0) {
            ssize_t n;
            for (;;) {
                n = read(fd, b, sizeof b);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                buf.append(b, (size_t)n);
            }
            size_t pos = 0, nl;
            while ((nl = buf.find('\n', pos)) != std::string::npos) {
                model.feed(buf.substr(pos, nl - pos));
                pos = nl + 1;
                if (trace) refresh();   /* every state in the trace, not only the last of a batch */
            }
            if (pos) buf.erase(0, pos);
            if (n == 0) { close(fd); fd = -1; }
        }
        refresh();
        if (child > 0) {   /* its end, also while something it started still holds the pipe */
            int st;
            pid_t r = waitpid(child, &st, WNOHANG);
            if (r == child) {
                if (fd >= 0) {   /* what it wrote before it ended */
                    ssize_t n;
                    for (;;) {
                        n = read(fd, b, sizeof b);
                        if (n < 0 && errno == EINTR) continue;
                        if (n <= 0) break;
                        buf.append(b, (size_t)n);
                    }
                    size_t pos = 0, nl;
                    while ((nl = buf.find('\n', pos)) != std::string::npos) { model.feed(buf.substr(pos, nl - pos)); pos = nl + 1; }
                    if (pos) buf.erase(0, pos);
                }
                finish_run(st);
            } else if (r < 0 && errno == ECHILD) finish_run(255 << 8);   /* not ours to wait for any more: it is gone */
        }
    }
    void retry_failed()
    {
        asking = false;
        w.show(retry, 0);
        for (Item &i : model.items)
            if (i.state == Item::FAILED) { i.state = Item::WAITING; i.reason.clear(); i.hint.clear(); i.runs_done = 0; i.cur = 0; i.kind.clear(); }
        std::vector<std::string> again = failed_ids;
        if (trace) fprintf(stderr, "ui: retry\n");
        if (!spawn(again)) {
            for (Item &i : model.items) if (i.state == Item::WAITING) { i.state = Item::FAILED; i.reason = "the install could not be started"; }
            refresh();
            ask();
        }
    }
};
Ui *ui;

WINAPI LRESULT wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_TIMER:
        if (wp == T_POLL) ui->poll_child();
        else if (wp == T_CLOSE) { w.kill_timer(h, T_CLOSE); w.destroy(h); }
        return 0;
    case WM_COMMAND:
        if ((wp & 0xFFFF) == ID_RETRY && ui->asking) ui->retry_failed();
        else if ((wp & 0xFFFF) == ID_CANCEL) {
            if (ui->trace) fprintf(stderr, "ui: cancel\n");
            ui->stop_child(); ui->result = 1; w.destroy(h);
        }
        return 0;
    case WM_CLOSE:
        if (ui->result == 0) { w.destroy(h); return 0; }
        if (ui->trace) fprintf(stderr, "ui: closed\n");
        ui->stop_child(); w.destroy(h);
        return 0;
    case WM_DESTROY:
        w.quit(0);
        return 0;
    }
    return w.defproc(h, m, wp, lp);
}

bool hook_env(const char *name, std::string &v)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    const char *e = h && h[0] == '1' ? getenv(name) : nullptr;
    if (!e) return false;
    v = e;
    return true;
}

int redist_ui_main()
{
    if (!tt::try_alloc_probe(((sizeof(std::string) > 512u ? sizeof(std::string) : 512u) + 16u * sizeof(void *)))) return 1;
    Ui u;
    ui = &u;
    std::string v;
    u.trace = hook_env("TITANIA_REDIST_UI_TRACE", v) && v == "1";
    die_at_install = hook_env("TITANIA_REDIST_UI_DIE", v) && v == "1";
    if (hook_env("TITANIA_REDIST_UI_ANSWER", v))
        for (size_t s = 0; s <= v.size();) {
            size_t c = v.find(',', s);
            if (c == std::string::npos) c = v.size();
            if (c > s && tt::try_deque_push_ok(u.answers)) u.answers.push_back(v.substr(s, c - s));
            s = c + 1;
        }
    int argc = 0;
    WCHAR **argv = TT_API("shell32", "CommandLineToArgvW", WCHAR **(WINAPI *)(const WCHAR *, int *))(
        TT_API("kernel32", "GetCommandLineW", const WCHAR *(WINAPI *)(void))(), &argc);
    if (!argv) return 1;
    std::vector<std::pair<std::string, std::string>> failed;
    std::string idlist;
    for (int i = 1; i < argc; i++) {
        tt::U8 au(argv[i]);
        if (!au.c_str()) { tt_LocalFree(argv); return 1; }
        std::string a = au.c_str();
        if (a == "--for" && i + 1 < argc) {
            tt::U8 pu(argv[++i]);
            if (!pu.c_str()) { tt_LocalFree(argv); return 1; }
            u.model.program = pu.c_str();
        } else if (a == "--failed" && i + 2 < argc) {
            tt::U8 idu(argv[i + 1]), ru(argv[i + 2]);
            if (!idu.c_str() || !ru.c_str()) { tt_LocalFree(argv); return 1; }
            failed.push_back({ idu.c_str(), ru.c_str() });
            i += 2;
        } else idlist = a;
    }
    tt_LocalFree(argv);
    const char *pfx = getenv("TITANIA_PREFIX");
    if (idlist.empty() || !pfx) { fprintf(stderr, "titania: usage: titania --redist-ui [--for NAME] [--failed ID REASON]... IDS PREFIX\n"); return 2; }
    const char *rt = tt_runtime_binary_path();
    if (strcmp(rt, "/proc/self/exe")) {
        u.self = rt;
    } else {
        char *self_buf = (char *)malloc(PATH_MAX);
        u.self = self_buf ? tt_runtime_exec(self_buf) : "/proc/self/exe";
        free(self_buf);
    }
    u.prefix = pfx;
    for (size_t s = 0; s <= idlist.size();) {
        size_t c = idlist.find(',', s);
        if (c == std::string::npos) c = idlist.size();
        if (c > s) u.ids.push_back(idlist.substr(s, c - s));
        s = c + 1;
    }
    /* the rows exist before the install says anything: labels from the table (src/redist.cpp) */
    for (const std::string &id : u.ids) {
        Item it; it.id = id;
        std::string retry;
        if (!tt_redist_describe(id.c_str(), it.label, it.archs, retry)) {
            it.label = id; it.state = Item::FAILED; it.reason = "Titania cannot install \"" + id + "\"";
        }
        for (auto &f : failed)
            if (f.first == id) { it.state = Item::FAILED; it.reason = f.second; it.hint = retry + " " + u.prefix; }
        u.model.items.push_back(it);
    }

    w.send = TT_API("user32", "SendMessageW", send_t);
    w.create = TT_API("user32", "CreateWindowExW", create_t);
    w.set_text = TT_API("user32", "SetWindowTextW", decltype(w.set_text));
    w.show = TT_API("user32", "ShowWindow", decltype(w.show));
    w.enable = TT_API("user32", "EnableWindow", decltype(w.enable));
    w.defproc = TT_API("user32", "DefWindowProcW", decltype(w.defproc));
    w.destroy = TT_API("user32", "DestroyWindow", decltype(w.destroy));
    w.quit = TT_API("user32", "PostQuitMessage", decltype(w.quit));
    w.set_timer = TT_API("user32", "SetTimer", decltype(w.set_timer));
    w.kill_timer = TT_API("user32", "KillTimer", decltype(w.kill_timer));
    w.beep = TT_API("user32", "MessageBeep", decltype(w.beep));
    DWORD icc[2] = { 8, 0x20 /* ICC_PROGRESS_CLASS */ };
    TT_API("comctl32", "InitCommonControlsEx", BOOL (WINAPI *)(const DWORD *))(icc);
    WNDCLASSEXW_ wc = {};
    wc.cbSize = sizeof wc;
    wc.proc = wndproc;
    wc.name = (const WCHAR *)u"RedistSetupWindow";
    wc.cursor = TT_API("user32", "LoadCursorW", HCURSOR (WINAPI *)(HINSTANCE, const WCHAR *))(nullptr, (const WCHAR *)(uintptr_t)32512 /* IDC_ARROW */);
    wc.bg = TT_API("user32", "GetSysColorBrush", HBRUSH (WINAPI *)(int))(15 /* COLOR_BTNFACE */);
    TT_API("user32", "RegisterClassExW", ATOM (WINAPI *)(const WNDCLASSEXW_ *))(&wc);
    /* no window anyone sees (the compositor refused the connection: windows are headless; TITANIA_REDIST_UI=1 asks for
     * one regardless) or none at all: 3, the program's process installs on stderr instead (review 120 M1) */
    const char *force = getenv("TITANIA_REDIST_UI");
    if (!tt_wl_available() && !(force && force[0] == '1')) { fprintf(stderr, "titania: no Wayland compositor for the install window\n"); return 3; }
    u.build();
    if (!u.wnd) { fprintf(stderr, "titania: the install window could not be created\n"); return 3; }
    u.refresh();
    bool any_failed = false;
    for (const Item &i : u.model.items) any_failed |= i.state == Item::FAILED;
    if (!any_failed) {
        if (!u.spawn(u.ids)) { fprintf(stderr, "titania: cannot start %s --install-redist\n", u.self.c_str()); return 1; }
    } else {
        u.failed_ids.clear();
        for (const Item &i : u.model.items) if (i.state == Item::FAILED) u.failed_ids.push_back(i.id);
        u.refresh();
        u.ask();
    }
    w.set_timer(u.wnd, T_POLL, 100, nullptr);
    tt::GuestScratch<MSG> msg;
    if (msg) {
        tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        typedef BOOL (WINAPI *getmsg_t)(MSG *, HWND, UINT, UINT);
        getmsg_t getmsg = TT_API("user32", "GetMessageW", getmsg_t);
        auto isdlg = TT_API("user32", "IsDialogMessageW", BOOL (WINAPI *)(HWND, MSG *));
        auto translate = TT_API("user32", "TranslateMessage", BOOL (WINAPI *)(const MSG *));
        auto dispatch = TT_API("user32", "DispatchMessageW", LRESULT (WINAPI *)(const MSG *));
        while (getmsg(msg.get(), nullptr, 0, 0) > 0) {
            if (u.wnd && isdlg && isdlg(u.wnd, msg.get())) continue;   /* Tab, Enter, Esc between the buttons */
            translate(msg.get());
            dispatch(msg.get());
        }
    }
    u.stop_child();
    if (u.trace) fprintf(stderr, "ui: result %d\n", u.result);
    return u.result;
}

} // namespace

int tt_redist_ui_main(void) { return redist_ui_main(); }
