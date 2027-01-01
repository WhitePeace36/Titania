/*
 * The Task Scheduler service and schtasks.exe.
 *
 * Schedule is one of the standard services (src/services.cpp); here it is a real process, started on
 * demand like Windows' trigger-start services: "svchost.exe -k netsvcs -p -s Schedule" (builtin program)
 * runs it with StartServiceCtrlDispatcher. It is started (tt_service_demand_start: a top-level process of its
 * own, not a child of whoever triggered it; elevated, with the prefix's default environment)
 *  - by the Task Scheduler API when a task needs it (Run, a registration trigger, a newly watched trigger),
 *    and by StartService("Schedule"),
 *  - at process start while some enabled task has a time, calendar, logon or boot trigger
 *    (<prefix>/tasksched/armed): a session of the prefix begins. Its boot and logon triggers fire once per
 *    host boot and once per host login (first_since, first_logon), not at every session.
 * It serves requests on a Unix socket in the user's private runtime directory (engine_addr; one versioned text
 * line each way, Titania processes of this user only), fires the triggers, runs the exec actions as the user
 * (the elevated token only for HighestAvailable and service-account tasks an administrator registered, else
 * the filtered one), applies MultipleInstancesPolicy and ExecutionTimeLimit, records each run
 * (src/taskschd_model.cpp state) and exits a few seconds after the last other process of the prefix: tasks run
 * only while the prefix has a session, never through host cron or systemd.
 */
#include "taskschd.h"
#include "com.h"
#include "oleauto.h"
#include "fingerprint.h"
#include "ndr.h"
#include "proclist.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/fd_io.h"
#include "util/flock_ns.h"
#include "util/guid.h"
#include "util/nosuspend.h"
#include "util/oleaut_decl.h"
#include "util/poll_eintr.h"
#include "util/random.h"
#include "util/sid.h"
#include "util/time64.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "util/wipe.h"
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <new>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <climits>
#include <map>

bool tt_service_demand_start(const char *name, const std::vector<std::string> &args, bool (*running)(void), bool wait);   /* services.cpp */
bool tt_hb_peer_ok(int sock);                 /* hbroker.cpp */
const char *tt_rt_dir(void);
void tt_token_elevate_process(void);          /* security.cpp */
void tt_services_autostart(bool delayed);     /* services.cpp */
DWORD tt_services_explorer_pid(void);         /* services.cpp */
bool tt_is_passive_explorer(const tt_procinfo &p);   /* services.cpp */
bool tt_services_session_alive(void);         /* services.cpp */
unsigned tt_session_look_ms(void);
int tt_caller_rights(void);                   /* security.cpp */
extern __thread bool tt_spawn_session1;       /* security_access.cpp: the next child runs in the user's session */

using namespace ts;

namespace {
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
std::string u8(const WCHAR *w) { if (!w) return ""; char *s = tt_w2u(w, -1); std::string r = s ? s : ""; free(s); return r; }

/* H1/M3: the scheduler's socket is a file in the user's private runtime directory (tt_rt_dir: 0700, ours, as the handle
 * broker's), named after the prefix's identity (device and inode: every spelling of its path is one scheduler). Both
 * sides check the other with the broker's rule (tt_hb_peer_ok: this user, this PID namespace, a Titania runtime).
 * (It was an abstract socket named after a hash of the prefix's path: any local user or sandbox of the network
 * namespace could run tasks through it or squat the name.) */
bool engine_addr(sockaddr_un *a, socklen_t *len)
{
    struct stat st;
    const char *d = tt_rt_dir();
    if (!tt_prefix || !*d || stat(tt_prefix, &st)) return false;
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    int n = snprintf(a->sun_path, sizeof a->sun_path, "%s/sched-%llx-%llx", d, (unsigned long long)st.st_dev, (unsigned long long)st.st_ino);
    if (n <= 0 || n >= (int)sizeof a->sun_path) return false;
    *len = (socklen_t)(offsetof(sockaddr_un, sun_path) + n + 1);
    return true;
}
/* held (flock) by the prefix's scheduler while it runs: one per prefix, and a cheap "is it there" for process start */
std::string engine_lock_path(void) { return state_dir(nullptr) + "/engine.lock"; }
int engine_connect(void)
{
    sockaddr_un a; socklen_t l;
    if (!engine_addr(&a, &l)) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int cr;
    do { cr = connect(fd, (sockaddr *)&a, l); } while (cr < 0 && errno == EINTR);
    if (cr < 0 || !tt_hb_peer_ok(fd)) { close(fd); return -1; }
    return fd;
}
/* does it serve? Never waits (bug: connect() waits for good once the queue of a scheduler that hangs is full) */
bool engine_running(void)
{
    sockaddr_un a; socklen_t l;
    int fd = engine_addr(&a, &l) ? socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) : -1;
    if (fd < 0) return false;
    int cr;
    do { cr = connect(fd, (sockaddr *)&a, l); } while (cr < 0 && errno == EINTR);
    bool runs = !cr ? tt_hb_peer_ok(fd) : errno == EAGAIN;   /* (EAGAIN: the queue is full) */
    close(fd);
    return runs;
}
int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
/* relative delays, limits and the idle exit: a wall-clock step (NTP, suspend, the user) neither fires nor holds them */
int64_t mono_s(void) { return mono_ms() / 1000; }
bool read_line(int fd, std::string *out, int timeout_ms)
{
    out->clear();
    int64_t deadline = timeout_ms >= 0 ? mono_ms() + timeout_ms : -1;
    char c;
    for (;;) {
        int rem = -1;
        if (deadline >= 0) {
            int64_t left = deadline - mono_ms();
            if (left < 0) return false;
            rem = left > INT32_MAX ? INT32_MAX : (int)left;
        }
        int pr = tt_poll_fd_eintr(fd, POLLIN, rem);
        if (pr <= 0) return false;
        ssize_t n;
        do n = read(fd, &c, 1); while (n < 0 && errno == EINTR);
        if (n <= 0) return false;
        if (c == '\n') return true;
        if (out->size() == out->capacity()) {
            size_t grow = out->capacity() ? out->capacity() * 2 : 256;
            if (!tt::try_str_reserve(*out, grow)) return false;
        }
        *out += c;
    }
}
bool write_all(int fd, const std::string &s)
{
    return tt_write_all_fd(fd, s.data(), s.size());
}
/* the request protocol: "tts<PROTO>\t<request>"; a scheduler of another Titania version (one prefix, two runtimes)
 * answers "badproto\t<its version>" and the client reports SCHED_E_SERVICE_NOT_RUNNING instead of misreading replies */
constexpr int PROTO = 2;
constexpr const char *PROTO_TAG = "tts2";
} // namespace

bool tt_sched_running(void) { return engine_running(); }   /* services.cpp: StartService("Schedule") */
/* tests only: TITANIA_TEST_HOOKS=1 and the file tasksched/<file>. test-fast: a second of the looks for the session's end is
 * a tenth of one; test-short-limit: services.exe waits 1 s for its hosts, not 10 */
bool tt_sched_test_hook(const char *file)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    return h && !strcmp(h, "1") && !access((state_dir(nullptr) + "/" + file).c_str(), F_OK);
}
/* is the scheduler's process there, from before it serves until it has ended? Never waits, whatever it does */
bool tt_sched_process_there(void)
{
    if (!tt_prefix) return false;
    std::string b = std::string(tt_prefix) + "/tasksched/engine.lock";
    int fd;
    do { fd = open(b.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    int fr;
    do { fr = flock(fd, LOCK_SH | LOCK_NB); } while (fr < 0 && errno == EINTR);
    bool held = fr != 0;   /* (the scheduler holds it exclusively) */
    close(fd);
    return held;
}
bool tt_sched_ensure_rpc(void)                             /* rpc_rt.cpp: demand-start Schedule on RPC lookup */
{
    if (tt_service_name && !strcasecmp(tt_service_name, "Schedule")) return false;
    if (engine_running()) return true;
    return tt_service_demand_start("Schedule", {}, engine_running, true);
}

std::string ts::request(const std::string &line, bool start)
{
    int fd = engine_connect();
    if (fd < 0 && start && (!tt_service_name || strcasecmp(tt_service_name, "Schedule"))) {
        if (!tt_service_demand_start("Schedule", {}, engine_running, true)) return "";
        fd = engine_connect();
    }
    if (fd < 0) return "";
    std::string r;
    if (!write_all(fd, std::string(PROTO_TAG) + "\t" + line + "\n") || !read_line(fd, &r, 30000)) r.clear();
    close(fd);
    if (!r.compare(0, 9, "badproto\t")) {
        static bool said;
        if (!said) tt_log("Task Scheduler: the scheduler of this prefix speaks protocol %s, not %d (another Titania version)\n", r.c_str() + 9, PROTO);
        said = true;
        r.clear();
    }
    return r;
}
DWORD ts::engine_pid(void)
{
    int fd = engine_connect();
    if (fd < 0) return 0;
    struct ucred c = {}; socklen_t l = sizeof c;
    DWORD pid = getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &l) ? 0 : (DWORD)c.pid;
    close(fd);
    return pid;
}

/* External-linkage COM interfaces for TASK_ACTION_COM_HANDLER (never anonymous namespace) */
namespace tt_ts_com {
static constexpr GUID IID_ITaskHandler_       = { 0x839D7762, 0x5121, 0x4009, { 0x92, 0x34, 0x4F, 0x0D, 0x19, 0x39, 0x4F, 0x04 } };
static constexpr GUID IID_ITaskHandlerStatus_ = { 0xEAEC7A8F, 0x27A0, 0x4DDC, { 0x86, 0x75, 0x14, 0x72, 0x6A, 0x01, 0xA3, 0x8A } };

struct ITaskHandlerStatus_ : tt::IUnknown {
    virtual HRESULT WINAPI UpdateStatus(short percentComplete, BSTR statusMessage) = 0;
    virtual HRESULT WINAPI TaskCompleted(HRESULT taskErrCode) = 0;
};

struct ITaskHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Start(tt::IUnknown *pHandlerServices, BSTR data) = 0;
    virtual HRESULT WINAPI Stop(HRESULT *pRetCode) = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Resume() = 0;
};
} // namespace tt_ts_com

/* ================================================================== the service */
namespace {
struct STARTUPINFOW_ { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; };
struct PROCINFO_ { HANDLE process, thread; DWORD pid, tid; };

struct AsyncAction {
    enum Kind { COM_HANDLER, SHOW_MESSAGE } kind = COM_HANDLER;
    std::string a1, a2;        /* COM: clsid, data; ShowMessage: title, body */
    int done_fd = -1;
    HANDLE thread = nullptr;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    std::atomic<bool> signaled{ false };
    std::atomic<bool> done{ false };
    bool stop = false;
    bool completed = false;
    HRESULT completed_hr = 0;  /* guarded by mu */
    HRESULT done_hr = 0;       /* written once before done.store(true, release), read after done.load(acquire) */
    ~AsyncAction() {
        if (done_fd >= 0) close(done_fd);
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }
    void signal_done(HRESULT hr) {
        if (signaled.exchange(true, std::memory_order_acq_rel)) return;
        done_hr = hr;
        done.store(true, std::memory_order_release);
        if (done_fd >= 0) {
            uint64_t one = 1;
            (void)tt_write_all_fd(done_fd, &one, sizeof(one));
        }
    }
    void request_stop() {
        tt::ScopedLock l(mu);
        stop = true;
        pthread_cond_broadcast(&cv);
    }
};

struct TaskHandlerStatusImpl final : tt_ts_com::ITaskHandlerStatus_ {
    LONG refs_ = 1;
    std::shared_ptr<AsyncAction> act_;
    explicit TaskHandlerStatusImpl(std::shared_ptr<AsyncAction> a) : act_(std::move(a)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, piid, sizeof(g));
        if (!memcmp(&g, &IID_IUnknown, sizeof(GUID)) || !memcmp(&g, &tt_ts_com::IID_ITaskHandlerStatus_, sizeof(GUID))) {
            AddRef();
            *out = static_cast<tt_ts_com::ITaskHandlerStatus_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI UpdateStatus(short, BSTR) override { return S_OK; }
    HRESULT WINAPI TaskCompleted(HRESULT taskErrCode) override {
        tt::ScopedLock l(act_->mu);
        act_->completed_hr = taskErrCode;
        act_->completed = true;
        pthread_cond_broadcast(&act_->cv);
        return S_OK;
    }
};

struct AsyncThreadArg {
    std::shared_ptr<AsyncAction> act;
    WCHAR *wt = nullptr;
    WCHAR *wb = nullptr;
    WCHAR *wclsid = nullptr;
    WCHAR *wdata = nullptr;
    BSTR bdata = nullptr;
    tt_ts_com::ITaskHandler_ *handler = nullptr;
    TaskHandlerStatusImpl *status = nullptr;
    void (WINAPI *co_uninit)(void) = nullptr;
    bool need_uninit = false;
    ~AsyncThreadArg() {
        free(wt);
        free(wb);
        free(wclsid);
        free(wdata);
    }
};

/* at_end=true: strictly signal-only (zero delete/free/COM Release/SysFreeString/locks). */
static void async_signal_on_end(void *p)
{
    auto *box = static_cast<AsyncThreadArg *>(p);
    if (box->act) box->act->signal_done((HRESULT)0x8000FFFFu /* E_UNEXPECTED */);
}

/* at_end=false: runs on SEH unwind / longjmp at tt_nosuspend == 0 to release all boxed resources. */
static void async_unwind_cleanup(void *p)
{
    auto *box = static_cast<AsyncThreadArg *>(p);
    if (!box || tt_unwind_ending) return;
    tt::UnwindUndo retry(box, async_unwind_cleanup, /*at_end=*/false);
    if (BSTR bdata = box->bdata) {
        box->bdata = nullptr;
        tt_SysFreeString(bdata);
    }
    if (TaskHandlerStatusImpl *status = box->status) {
        box->status = nullptr;
        status->Release();
    }
    if (tt_ts_com::ITaskHandler_ *handler = box->handler) {
        box->handler = nullptr;
        tt::com_release_safe(handler);
    }
    if (box->need_uninit) {
        auto co_uninit = box->co_uninit;
        box->need_uninit = false;
        if (co_uninit) co_uninit();
    }
    retry.end();
    delete box;
}

static WINAPI DWORD async_action_thread(void *param)
{
    auto *box = static_cast<AsyncThreadArg *>(param);
    /* Order matters: res_u (outer, at_end=false) runs AFTER sig_u (inner, at_end=true) on SEH unwind
     * so box->act is still live when sig_u signals done_fd; on TerminateThread only sig_u runs. */
    tt::UnwindUndo res_u(box, async_unwind_cleanup, /*at_end=*/false);
    tt::UnwindUndo sig_u(box, async_signal_on_end, /*at_end=*/true);
    HRESULT hr = S_OK;

    if (box->act->kind == AsyncAction::SHOW_MESSAGE) {
        auto mb = (int (WINAPI *)(HWND, const WCHAR *, const WCHAR *, UINT))TT_CACHED_FN("user32", "MessageBoxW");
        if (!mb) {
            hr = (HRESULT)0x80004001u;
        } else {
            box->wt = tt_u2w(box->act->a1.c_str(), -1);
            box->wb = tt_u2w(box->act->a2.c_str(), -1);
            mb(nullptr, box->wb, box->wt, 0 /* MB_OK */);
        }
    } else {
        auto co_init = (HRESULT (WINAPI *)(void *, DWORD))TT_CACHED_FN("ole32", "CoInitializeEx");
        auto co_uninit = (void (WINAPI *)(void))TT_CACHED_FN("ole32", "CoUninitialize");
        auto clsid_from_str = (HRESULT (WINAPI *)(const WCHAR *, GUID *))TT_CACHED_FN("ole32", "CLSIDFromString");
        auto co_create = (HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **))TT_CACHED_FN("ole32", "CoCreateInstance");
        if (!co_init || !co_uninit || !clsid_from_str || !co_create) {
            hr = (HRESULT)0x80004001u;
        } else {
            box->co_uninit = co_uninit;
            HRESULT init_hr = co_init(nullptr, 0 /* COINIT_MULTITHREADED */);
            box->need_uninit = (init_hr == S_OK || init_hr == S_FALSE);

            box->wclsid = tt_u2w(box->act->a1.c_str(), -1);
            GUID clsid{};
            hr = box->wclsid ? clsid_from_str(box->wclsid, &clsid) : E_OUTOFMEMORY;
            free(box->wclsid); box->wclsid = nullptr;
            if (hr >= 0) {
                GUID iid_th = tt_ts_com::IID_ITaskHandler_;
                hr = co_create(&clsid, nullptr, 0x17 /* CLSCTX_ALL */, &iid_th, (void **)&box->handler);
                if (hr >= 0 && box->handler) {
                    if (!tt_probe_com_slots(box->handler, { 3, 4 }, true)) {
                        auto *h = box->handler; box->handler = nullptr;
                        tt::com_release_safe(h);
                        hr = E_NOINTERFACE;
                    } else {
                        box->status = new (std::nothrow) TaskHandlerStatusImpl(box->act);
                        if (!box->status) {
                            auto *h = box->handler; box->handler = nullptr;
                            tt::com_release_safe(h);
                            hr = E_OUTOFMEMORY;
                        } else {
                            if (!box->act->a2.empty()) {
                                box->wdata = tt_u2w(box->act->a2.c_str(), -1);
                                box->bdata = box->wdata ? tt_SysAllocString(box->wdata) : nullptr;
                                free(box->wdata); box->wdata = nullptr;
                            }
                            { tt::AppCall app; hr = box->handler->Start(box->status, box->bdata); }
                            if (box->bdata) { BSTR b = box->bdata; box->bdata = nullptr; tt_SysFreeString(b); }
                            if (hr >= 0) {
                                bool stopped = false;
                                {
                                    tt::ScopedLock l(box->act->mu);
                                    while (!box->act->completed && !box->act->stop)
                                        tt_cond_wait(&box->act->cv, &box->act->mu, nullptr);
                                    if (box->act->completed) hr = box->act->completed_hr;
                                    else stopped = true;
                                }
                                if (stopped) {
                                    HRESULT stop_hr = SCHED_S_TASK_TERMINATED;
                                    { tt::AppCall app; box->handler->Stop(&stop_hr); }
                                    hr = stop_hr;
                                }
                            }
                            auto *st = box->status; box->status = nullptr;
                            st->Release();
                            auto *h = box->handler; box->handler = nullptr;
                            tt::com_release_safe(h);
                        }
                    }
                }
            }
            if (box->need_uninit) {
                box->need_uninit = false;
                box->co_uninit();
            }
        }
    }

    {
        tt::NoSuspend ns;
        sig_u.end();
        box->act->signal_done(hr);
    }
    res_u.end();
    delete box;
    return 0;
}

struct Inst {
    std::string guid, path;
    std::vector<std::string> args;
    Node *task = nullptr;      /* the definition it started with */
    size_t action = 0;
    HANDLE proc = nullptr; DWORD pid = 0; int pidfd = -1;
    std::shared_ptr<AsyncAction> async_act;
    int64_t start = 0, limit = 0;   /* start: the wall time shown; the limit runs on mono_start */
    int64_t mono_start = 0;
    HRESULT result = 0;
    bool stopping = false;
    bool admin = false;        /* registered by a full administrator (TaskState::elevated) */
};
/* delay: per trigger, the RandomDelay drawn at its last start (-1: none yet); its repetitions follow that start.
 * xml: the definition, to keep the delays and the delayed firings of a task that reload() finds unchanged */
struct Watch { std::string path, xml; Node *task; std::vector<int64_t> next, delay; };
struct Pending { std::string path; int64_t due; bool timed; };   /* due: mono_s(); timed: a time trigger's RandomDelay */

int listen_fd = -1;
int start_lock_fd = -1;
std::atomic<bool> stop_requested{ false };
std::vector<Inst *> running;
std::vector<std::pair<std::string, std::vector<std::string>>> queued;
std::vector<Watch> watched;
std::vector<Pending> pending;   /* registration, logon, boot and (RandomDelay) time triggers waiting for their delay */
int64_t last_tick;

std::string new_guid(void)
{
    struct { DWORD d1; WORD d2, d3; BYTE d4[8]; } g{};
    ((LONG (WINAPI *)(void *))TT_CACHED_FN("ole32", "CoCreateGuid"))(&g);
    return tt_guid_format_a(g);
}
bool setting(Node *t, const char *leaf, bool def) { bool v = def; if (Node *e = find(t, std::string("Settings/") + leaf)) parse_bool(e->text, &v); return v; }
Node *load_path(const std::string &path)
{
    std::vector<std::string> p;
    if (split_path("\\", path, &p)) return nullptr;
    bool dir; std::string h = host_path(p, &dir);
    Node *t;
    if (h.empty() || dir || load_task(h, &t)) return nullptr;
    return t;
}
void record(const Inst *in)
{
    std::string f = state_dir("run") + "/" + in->guid;
    std::string d = "path=" + in->path + "\npid=" + std::to_string(in->pid) + "\nstart=" + std::to_string((long long)in->start) +
                    "\naction=" + (in->action < 32 ? std::to_string(in->action + 1) : "") + "\n";
    tt_write_file_atomic(f.c_str(), d.data(), d.size(), 0600, false);
}
std::string expand(const std::string &s)
{
    tt::U16 w(s.c_str());
    typedef DWORD (WINAPI *exp_t)(const WCHAR *, WCHAR *, DWORD);
    exp_t e = (exp_t)TT_CACHED_FN("kernel32", "ExpandEnvironmentStringsW");
    DWORD n = e(w.c_str(), nullptr, 0);
    if (!n) return s;
    std::vector<WCHAR> b(n + 1);
    e(w.c_str(), b.data(), n + 1);
    return u8(b.data());
}
/* $(Arg0) ... $(Arg31): single forward pass into fallible TryBuf. Enforces Win11's explicit
 * CreateProcessW UNICODE_STRING command-line limit (32766 WCHARs, src/spawn.cpp) without silent truncation. */
enum class SubRes { Ok, TooLong, Oom };
static inline size_t utf8_u16_step(unsigned char c)
{
    if ((c & 0xC0u) == 0x80u) return 0;   /* UTF-8 continuation byte */
    return (c & 0xF8u) == 0xF0u ? 2u : 1u; /* 4-byte lead => surrogate pair */
}
SubRes substitute(const std::string &s, const std::vector<std::string> &args,
                  std::string *res, bool trim_trailing_ws, size_t max_u16, size_t *u16_out)
{
    res->clear();
    tt::TryBuf out, pending_ws;
    size_t out_u16 = 0, ws_u16 = 0;
    bool ws_overflow = false;
    auto push_bytes = [&](const char *p, size_t len) -> SubRes {
        for (size_t k = 0; k < len; k++) {
            unsigned char c = (unsigned char)p[k];
            if (trim_trailing_ws && isspace(c)) {
                if (!ws_overflow) {
                    if (out_u16 + ws_u16 + 1u > max_u16) ws_overflow = true;
                    else {
                        if (!pending_ws.append(&c, 1)) return SubRes::Oom;
                        ws_u16++;
                    }
                }
                continue;
            }
            if (ws_overflow) return SubRes::TooLong;
            if (pending_ws.size()) {
                if (out_u16 + ws_u16 > max_u16) return SubRes::TooLong;
                if (!out.append(pending_ws.data(), pending_ws.size())) return SubRes::Oom;
                out_u16 += ws_u16;
                pending_ws.drop_front(pending_ws.size());
                ws_u16 = 0;
            }
            size_t step = utf8_u16_step(c);
            if (out_u16 + step > max_u16) return SubRes::TooLong;
            if (!out.append(&c, 1)) return SubRes::Oom;
            out_u16 += step;
        }
        return SubRes::Ok;
    };
    size_t i = 0, n = s.size();
    while (i < n) {
        if (s[i] == '$' && i + 6 < n && !s.compare(i, 5, "$(Arg")) {
            size_t j = i + 5;
            if (j < n && s[j] >= '0' && s[j] <= '9') {
                unsigned idx = (unsigned)(s[j] - '0');
                size_t k = j + 1;
                if (k < n && s[k] >= '0' && s[k] <= '9' && idx != 0) {
                    idx = idx * 10 + (unsigned)(s[k] - '0');
                    k++;
                }
                if (k < n && s[k] == ')' && idx < 32) {
                    if (idx < args.size()) {
                        SubRes sr = push_bytes(args[idx].data(), args[idx].size());
                        if (sr != SubRes::Ok) return sr;
                    }
                    i = k + 1;
                    continue;
                }
            }
        }
        SubRes sr = push_bytes(&s[i++], 1);
        if (sr != SubRes::Ok) return sr;
    }
    if (!tt::try_str_reset_resize(*res, out.size())) return SubRes::Oom;
    if (out.size()) memcpy(res->data(), out.data(), out.size());
    if (u16_out) *u16_out = out_u16;
    return SubRes::Ok;
}
void close_handle(HANDLE h) { if (h) ((BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "CloseHandle"))(h); }
bool is_local_domain(const std::string &dom)
{
    return dom.empty() || dom == "." || !strcasecmp(dom.c_str(), "localhost") ||
           !strcasecmp(dom.c_str(), tt_fp::computer_name().c_str()) ||
           !strcasecmp(dom.c_str(), tt_fp::host_computer_name().c_str());
}
bool is_current_user(const std::string &u)
{
    if (u.empty()) return false;
    if (!strcasecmp(u.c_str(), tt_fp::user_sid_string().c_str())) return true;
    size_t bs = u.rfind('\\');
    if (bs != std::string::npos)
        return !strcasecmp(u.substr(bs + 1).c_str(), tt_user_name()) && is_local_domain(u.substr(0, bs));
    size_t at = u.find('@');
    if (at != std::string::npos)
        return !strcasecmp(u.substr(0, at).c_str(), tt_user_name()) && is_local_domain(u.substr(at + 1));
    return !strcasecmp(u.c_str(), tt_user_name());
}
bool resolve_group_sid(const std::string &ru, std::string *sid_out)
{
    if (ru.empty() || service_account(ru)) return false;
    uint8_t sid[68]; DWORD slen = sizeof sid; WCHAR dom[256]; DWORD dlen = 256; int use = 0;
    if ((ru[0] == 'S' || ru[0] == 's') && ru[1] == '-') {
        if (!tt_sid_parse_a(ru.c_str(), sid)) return false;
        WCHAR nm[256]; DWORD nlen = 256;
        auto lk = (BOOL (WINAPI *)(const WCHAR *, const void *, WCHAR *, DWORD *, WCHAR *, DWORD *, int *))TT_CACHED_FN("advapi32", "LookupAccountSidW");
        if (!lk || !lk(nullptr, sid, nm, &nlen, dom, &dlen, &use)) return false;
    } else {
        tt::U16 wru(ru.c_str());
        auto lk = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *, DWORD *, WCHAR *, DWORD *, int *))TT_CACHED_FN("advapi32", "LookupAccountNameW");
        if (!lk || !lk(nullptr, wru.c_str(), sid, &slen, dom, &dlen, &use)) return false;
    }
    if (use != 2 && use != 4 && use != 5) return false;
    char buf[128];
    if (tt_sid_format_a(sid, buf, sizeof buf) <= 0) return false;
    *sid_out = buf;
    return true;
}
/* a job for a task's program (Win11 26100, question 133): its children are in it too in the user's session, not those of a task in
 * session 0. It ends nobody, /end neither. In the user's session no child may break away (question 150a: limit flags 0, error 5). Our
 * handle keeps the job for the children (their CreateProcess asks us), so it stays open while one of its processes runs */
HANDLE task_job(bool user_session)
{
    static std::vector<HANDLE> jobs;
    std::erase_if(jobs, [](HANDLE h) {
        DWORD acct[12] = {};   /* JOBOBJECT_BASIC_ACCOUNTING_INFORMATION: ActiveProcesses at 40 */
        if (!((BOOL (WINAPI *)(HANDLE, int, void *, DWORD, DWORD *))TT_CACHED_FN("kernel32", "QueryInformationJobObject"))(h, 1, acct, sizeof acct, nullptr) || acct[10]) return false;
        close_handle(h);
        return true;
    });
    HANDLE h = ((HANDLE (WINAPI *)(void *, const WCHAR *))TT_CACHED_FN("kernel32", "CreateJobObjectW"))(nullptr, nullptr);
    if (!h) return h;
    struct alignas(8) { int64_t times[2]; DWORD flags; SIZE_T ws[2]; DWORD active; ULONG_PTR affinity; DWORD priority, sched; uint64_t io[6]; SIZE_T memory[4]; } lim = {};
    static_assert(sizeof lim == (TT_64 ? 144 : 112), "JOBOBJECT_EXTENDED_LIMIT_INFORMATION");
    lim.flags = user_session ? 0 : 0x1000 /* JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK */;
    if (!((BOOL (WINAPI *)(HANDLE, int, void *, DWORD))TT_CACHED_FN("kernel32", "SetInformationJobObject"))(h, 9, &lim, sizeof lim)) { close_handle(h); return nullptr; }
    jobs.push_back(h);
    return h;
}

/* the instance's current action; false when none could be started (the instance is over) */
bool start_action(Inst *in)
{
    Node *acts = find(in->task, "Actions");
    while (acts && in->action < acts->kids.size()) {
        Node *a = acts->kids[in->action];
        if (a->name == "ComHandler" || a->name == "ShowMessage") {
            auto act = tt::try_make_shared<AsyncAction>();
            if (!act) { in->result = E_OUTOFMEMORY; return false; }
            act->done_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            if (a->name == "ComHandler") {
                act->kind = AsyncAction::COM_HANDLER;
                act->a1 = expand(text(a, "ClassId"));
                std::string data_sub;
                if (substitute(expand(text(a, "Data")), in->args, &data_sub, false, SIZE_MAX, nullptr) != SubRes::Ok) {
                    in->result = E_OUTOFMEMORY;
                    return false;
                }
                act->a2 = std::move(data_sub);
            } else {
                act->kind = AsyncAction::SHOW_MESSAGE;
                std::string t_sub, b_sub;
                if (substitute(expand(text(a, "Title")), in->args, &t_sub, false, SIZE_MAX, nullptr) != SubRes::Ok ||
                    substitute(expand(text(a, "Body")), in->args, &b_sub, false, SIZE_MAX, nullptr) != SubRes::Ok) {
                    in->result = E_OUTOFMEMORY;
                    return false;
                }
                act->a1 = std::move(t_sub);
                act->a2 = std::move(b_sub);
            }
            auto *targ = new (std::nothrow) AsyncThreadArg{ act };
            if (!targ) { in->result = E_OUTOFMEMORY; return false; }
            typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
            HANDLE th = ((ct_t)TT_CACHED_FN("kernel32", "CreateThread"))(nullptr, 0, async_action_thread, targ, 0, nullptr);
            if (!th) {
                delete targ;
                in->result = TS_HR_WIN32(tt_get_last_error());
                return false;
            }
            act->thread = th;
            in->async_act = std::move(act);
            in->pid = (DWORD)getpid();
            record(in);
            return true;
        }
        if (a->name != "Exec") {
            TT_FIXME("task %s: %s actions are not run\n", in->path.c_str(), a->name.c_str());
            in->result = (HRESULT)0x80004001;   /* E_NOTIMPL */
            in->action++;
            continue;
        }
        /* as Windows: the definition's environment variables first, then the parameters of Run ($(Arg0)..) as given */
        constexpr size_t kWinCmdMaxWchars = 32766u;   /* Win11 CreateProcessW UNICODE_STRING limit (src/spawn.cpp) */
        std::string cmd, args;
        size_t cmd_u16 = 0, args_u16 = 0;
        SubRes csr = substitute(expand(text(a, "Command")), in->args, &cmd, true, kWinCmdMaxWchars, &cmd_u16);
        if (csr != SubRes::Ok) {
            in->result = csr == SubRes::Oom ? E_OUTOFMEMORY : TS_HR_WIN32(206 /* ERROR_FILENAME_EXCED_RANGE */);
            return false;
        }
        std::string line = cmd.size() && cmd[0] == '"' ? cmd : "\"" + cmd + "\"";
        size_t line_u16 = cmd_u16 + (cmd.size() && cmd[0] == '"' ? 0u : 2u);
        if (line_u16 > kWinCmdMaxWchars) {
            in->result = TS_HR_WIN32(206 /* ERROR_FILENAME_EXCED_RANGE */);
            return false;
        }
        /* environment variables in Arguments too, as in Command and WorkingDirectory: those of the definition, expanded at
         * run time in the scheduler's (the task user's) environment; the parameters of Run go in as given (same order) */
        SubRes asr = substitute(expand(text(a, "Arguments")), in->args, &args, false, kWinCmdMaxWchars, &args_u16);
        if (asr != SubRes::Ok || (!args.empty() && line_u16 + 1u + args_u16 > kWinCmdMaxWchars)) {
            in->result = asr == SubRes::Oom ? E_OUTOFMEMORY : TS_HR_WIN32(206 /* ERROR_FILENAME_EXCED_RANGE */);
            return false;
        }
        if (!args.empty()) line += " " + args;
        std::string dir = expand(text(a, "WorkingDirectory"));
        if (dir.size() > 1 && dir[0] == '"' && dir.back() == '"') dir = dir.substr(1, dir.size() - 2);
        if (dir.empty()) dir = expand("%windir%\\system32");   /* Windows' default (M2: was the scheduler's, whoever started it) */
        WCHAR *cl_raw = tt_u2w(line.c_str(), -1);
        if (!cl_raw) { in->result = E_OUTOFMEMORY; return false; }
        std::unique_ptr<WCHAR, decltype(&free)> cl_guard(cl_raw, free);
        tt::U16 wd(dir.c_str());
        STARTUPINFOW_ si = {}; si.cb = sizeof si;
        PROCINFO_ pi = {};
        /* the principal in Titania's elevation model (src/security.cpp). H2/H3: the elevated token only for a task a full
         * administrator registered, and then for HighestAvailable and for a service account (SYSTEM: an updater that
         * writes Program Files); everything else, also a file dropped into the store by hand, gets the filtered token */
        Node *pr = find(in->task, "Principals/Principal");
        std::string uid = pr ? text(pr, "UserId") : "", lt = pr ? text(pr, "LogonType") : "";
        const WCHAR *svc_wname = nullptr;
        bool svc_uid = !canonical_service_account(uid, &svc_wname).empty();
        bool svc = pr && (svc_uid || lt == "ServiceAccount");
        if (svc && !svc_wname) svc_wname = (const WCHAR *)u"System";
        bool elevate = in->admin && (svc || (pr && text(pr, "RunLevel") == "HighestAvailable"));
        tt_spawn_elevate = elevate; tt_spawn_deelevate = !elevate;
        /* InteractiveToken, a group, and no LogonType or principal: the user's session, S4U and SYSTEM: 0 (Win11 26100, questions
         * 133, 150a); InteractiveTokenOrPassword runs interactively when the named user is logged on, else session 0. */
        bool itop_user = lt == "InteractiveTokenOrPassword" && !uid.empty() && is_current_user(uid);
        bool sess1 = !svc && lt != "S4U" && lt != "Password" && (lt != "InteractiveTokenOrPassword" || itop_user);
        tt_spawn_session1 = sess1;
        HANDLE svc_tok = nullptr;
        if (in->admin && svc && svc_wname) {
            auto lu = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD, HANDLE *))TT_CACHED_FN("advapi32", "LogonUserW");
            if (!lu || !lu(svc_wname, (const WCHAR *)u"NT AUTHORITY", nullptr, 5 /* LOGON32_LOGON_SERVICE */, 0, &svc_tok) || !svc_tok) {
                DWORD e = tt_get_last_error();
                if (!e) e = 1326;
                tt_spawn_elevate = tt_spawn_deelevate = false;
                tt_spawn_session1 = false;
                tt_log("task %s: service account logon failed (error %u)\n", in->path.c_str(), e);
                in->result = TS_HR_WIN32(e);
                return false;
            }
        }
        /* Settings/Priority (TaskSettings.Priority page), 7 without one: BELOW_NORMAL_PRIORITY_CLASS (question 150a).
         * Pass directly in dwCreationFlags so SYSTEM/LocalService/NetworkService (il=0x4000) get it atomically too. */
        static const DWORD classes[11] = { 0x100, 0x80, 0x8000, 0x8000, 0x20, 0x20, 0x20, 0x4000, 0x4000, 0x40, 0x40 };
        unsigned prio = (unsigned)atoi(text(in->task, "Settings/Priority", "7").c_str());
        DWORD cflags = 0x404u /* CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED */ | classes[prio > 10 ? 7 : prio];
        typedef BOOL (WINAPI *cp_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
        typedef BOOL (WINAPI *cpau_t)(HANDLE, const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
        BOOL ok = svc_tok
            ? ((cpau_t)TT_CACHED_FN("advapi32", "CreateProcessAsUserW"))(svc_tok, nullptr, cl_raw, nullptr, nullptr, FALSE, cflags, nullptr,
                                                             dir.empty() ? nullptr : wd.c_str(), &si, &pi)
            : ((cp_t)TT_CACHED_FN("kernel32", "CreateProcessW"))(nullptr, cl_raw, nullptr, nullptr, FALSE, cflags, nullptr,
                                                     dir.empty() ? nullptr : wd.c_str(), &si, &pi);
        close_handle(svc_tok);
        tt_spawn_elevate = tt_spawn_deelevate = false;
        tt_spawn_session1 = false;
        if (!ok) {
            DWORD e = tt_get_last_error();
            tt_log("task %s: cannot run %s (error %u)\n", in->path.c_str(), line.c_str(), e);
            in->result = TS_HR_WIN32(e);
            return false;   /* Windows stops at the first action that cannot start */
        }
        HANDLE job = task_job(sess1);
        if (!job || !((BOOL (WINAPI *)(HANDLE, HANDLE))TT_CACHED_FN("kernel32", "AssignProcessToJobObject"))(job, pi.process))
            tt_log("task %s: its program runs in no job (error %u)\n", in->path.c_str(), tt_get_last_error());
        in->proc = pi.process; in->pid = tt_linux_id(pi.pid);
        if (in->pidfd >= 0) close(in->pidfd);
        in->pidfd = in->pid ? (int)syscall(SYS_pidfd_open, (pid_t)in->pid, 0) : -1;
        ((DWORD (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "ResumeThread"))(pi.thread);
        close_handle(pi.thread);
        TT_TRACE("task %s: action %zu is pid %u: %s\n", in->path.c_str(), in->action + 1, pi.pid, line.c_str());
        record(in);
        return true;
    }
    return false;
}
void finish(Inst *in)
{
    if (in->async_act) {
        in->async_act->request_stop();
        if (in->async_act->thread) {
            ((DWORD (WINAPI *)(HANDLE, DWORD))TT_CACHED_FN("kernel32", "WaitForSingleObject"))(in->async_act->thread, 5000);
            close_handle(in->async_act->thread);
            in->async_act->thread = nullptr;
        }
        in->async_act.reset();
    }
    { StateLock lk; if (lk.fd >= 0) { TaskState s = load_state(in->path); s.result = in->result; save_state(in->path, s); } }
    unlink((state_dir("run") + "/" + in->guid).c_str());
    if (in->pidfd >= 0) { close(in->pidfd); in->pidfd = -1; }
    close_handle(in->proc);
    node_unref(in->task);
    TT_TRACE("task %s: finished, result %#x\n", in->path.c_str(), (unsigned)in->result);
    std::string path = in->path;
    running.erase(std::find(running.begin(), running.end(), in));
    delete in;
}
void terminate(Inst *in, HRESULT why)
{
    if (in->proc) ((BOOL (WINAPI *)(HANDLE, UINT))TT_CACHED_FN("kernel32", "TerminateProcess"))(in->proc, (UINT)why);
    if (in->async_act) in->async_act->request_stop();
    in->result = why; in->stopping = true;
}

enum { BY_TRIGGER, ON_DEMAND, QUEUED };
/* how: a trigger, Run (flags: TASK_RUN_*), the queue of MultipleInstancesPolicy Queue (checked when it was asked) */
HRESULT start_task(const std::string &path, const std::vector<std::string> &args, int how, LONG flags, std::string *guid_out)
{
    Node *t = load_path(path);
    if (!t) return TS_HR_WIN32(2);
    bool enabled = setting(t, "Enabled", true);
    /* H1: the scheduler checks a Run itself (the client's checks are only the early answer) */
    if (how == ON_DEMAND && !setting(t, "AllowStartOnDemand", true)) { node_unref(t); return SCHED_E_START_ON_DEMAND; }
    if (!enabled && (how == BY_TRIGGER || (how == ON_DEMAND && !(flags & 2 /* TASK_RUN_IGNORE_CONSTRAINTS */)))) { node_unref(t); return SCHED_E_TASK_DISABLED; }
    if (Node *pr = find(t, "Principals/Principal")) {
        std::string lt = text(pr, "LogonType"), uid = text(pr, "UserId");
        if (lt == "InteractiveTokenOrPassword" && !uid.empty() && !is_current_user(uid)) {
            node_unref(t);
            return (HRESULT)0x80041320u;   /* SCHED_E_USER_NOT_LOGGED_ON (Win11 26100 Q150b) */
        }
    }
    std::string policy = text(t, "Settings/MultipleInstancesPolicy", "IgnoreNew");
    std::vector<Inst *> mine;
    for (Inst *i : running) if (!strcasecmp(i->path.c_str(), path.c_str()) && !i->stopping) mine.push_back(i);
    if (!mine.empty()) {
        if (policy == "IgnoreNew") { node_unref(t); return (HRESULT)0x8004131F; }   /* SCHED_E_ALREADY_RUNNING */
        if (policy == "Queue") {
            queued.emplace_back(path, args);
            node_unref(t);
            if (guid_out) *guid_out = new_guid();
            return S_OK;
        }
        if (policy == "StopExisting") for (Inst *i : mine) terminate(i, SCHED_S_TASK_TERMINATED);
    }
    Inst *in = new (std::nothrow) Inst;
    if (!in) { node_unref(t); return E_OUTOFMEMORY; }
    in->guid = new_guid(); in->path = path; in->args = args; in->task = t; in->start = time(nullptr); in->mono_start = mono_ms();
    int64_t lim = 72 * 3600;
    if (has(t, "Settings/ExecutionTimeLimit") && !parse_duration(text(t, "Settings/ExecutionTimeLimit"), &lim)) lim = 72 * 3600;
    in->limit = lim;   /* PT0S: no limit */
    {
        StateLock lk;
        if (lk.fd < 0) { node_unref(t); delete in; return TS_HR_WIN32(5); }
        TaskState s = load_state(path);
        in->admin = s.elevated;
        s.last_run = in->start; s.result = SCHED_S_TASK_RUNNING;
        save_state(path, s);
    }
    running.push_back(in);
    if (guid_out) *guid_out = in->guid;
    if (!start_action(in)) finish(in);
    return S_OK;
}

/* the time-based triggers of every enabled task, with the next time each fires after `base` */
void reload(int64_t base)
{
    std::vector<Watch> old;
    old.swap(watched);
    std::vector<std::pair<std::string, Node *>> all;
    all_tasks(&all);
    for (auto &t : all) {
        Watch w; w.path = t.first; w.task = t.second;
        Node *tr = find(w.task, "Triggers");
        if (!setting(w.task, "Enabled", true) || !tr) { node_unref(w.task); continue; }
        int64_t b = base;
        /* StartWhenAvailable: a run missed while no session was there is made up now */
        if (setting(w.task, "StartWhenAvailable", false)) {   /* (M6: never run: since its registration) */
            TaskState s = load_state(w.path);
            int64_t since = s.last_run ? s.last_run : s.registered;
            if (since && since < b) b = since;
        }
        for (Node *k : tr->kids) w.next.push_back(next_fire(k, b));
        w.delay.assign(w.next.size(), -1);
        w.xml = write_xml(w.task, false);
        watched.push_back(w);
    }
    /* a task re-registered with other triggers, disabled or deleted: its delayed time trigger firings and the delays
     * drawn for it go (bug, review 180 L2: they still ran once); an unchanged one keeps them */
    auto same = [&](const std::string &path) -> Watch * {
        Watch *n = nullptr;
        for (Watch &w : watched) if (w.path == path) n = &w;
        if (!n) return nullptr;
        for (Watch &o : old) if (o.path == path && o.xml == n->xml) return n;
        return nullptr;
    };
    for (Watch &o : old)
        if (Watch *n = same(o.path)) n->delay = o.delay;
    for (size_t i = 0; i < pending.size();) {
        if (pending[i].timed && !same(pending[i].path)) pending.erase(pending.begin() + (long)i);
        else i++;
    }
    for (Watch &w : old) node_unref(w.task);
}
/* the RandomDelay of a time trigger: a delay picked uniformly from [0, RandomDelay] at each start of the trigger (its
 * repetitions keep it, as on Windows: the delay moves the start), so that the updaters of many machines (and of one
 * launcher's tasks) do not all start in the same second. The test hooks (TITANIA_TEST_HOOKS=1) pick the whole delay,
 * so a test sees a fixed one. */
int64_t random_delay(Node *k)
{
    int64_t d = 0;
    if (!has(k, "RandomDelay") || !parse_duration(text(k, "RandomDelay"), &d) || d <= 0) return 0;
    if (d > 366 * 86400) d = 366 * 86400;
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (h && !strcmp(h, "1")) return d;
    uint64_t r = 0;
    if (!tt_getrandom_full(&r, sizeof r))
        r = (uint64_t)time(nullptr) * 2654435761u;
    return (int64_t)(r % (uint64_t)(d + 1));
}
void fire_due(int64_t now)
{
    for (Watch &w : watched) {
        Node *tr = find(w.task, "Triggers");
        bool due = false;
        for (size_t i = 0; tr && i < tr->kids.size() && i < w.next.size(); i++)
            if (w.next[i] <= now) {
                Node *k = tr->kids[i];
                int64_t x = w.next[i];
                w.next[i] = next_fire(k, now);
                /* a new draw at a start (not a repetition) or when none was drawn yet (bug, review 180 L1: every repetition
                 * drew its own, so the intervals jittered and firings piled up out of order) */
                if (w.delay[i] < 0 || next_fire(k, x - 1, true) == x) w.delay[i] = random_delay(k);
                if (int64_t d = w.delay[i]) {
                    TT_TRACE("task %s: time trigger, random delay %llds\n", w.path.c_str(), (long long)d);
                    pending.push_back(Pending{ w.path, mono_s() + (x + d - now), true });   /* x <= now: what is left of it */
                } else due = true;
            }
        if (due) { TT_TRACE("task %s: time trigger\n", w.path.c_str()); start_task(w.path, {}, BY_TRIGGER, 0, nullptr); }
    }
    int64_t mono = mono_s();
    for (size_t i = 0; i < pending.size();) {
        if (pending[i].due > mono) { i++; continue; }
        std::string p = pending[i].path;
        pending.erase(pending.begin() + (long)i);
        start_task(p, {}, BY_TRIGGER, 0, nullptr);
    }
}
/* logon / boot / registration triggers of tasks: their delays */
void add_event_triggers(int type, const std::string &only)
{
    std::vector<std::pair<std::string, Node *>> all;
    all_tasks(&all);
    std::string me = tt_user_name();
    for (auto &t : all) {
        Node *tr = find(t.second, "Triggers");
        bool want = tr && setting(t.second, "Enabled", true) && (only.empty() || !strcasecmp(only.c_str(), t.first.c_str()));
        int64_t delay = -1;
        for (size_t i = 0; want && i < tr->kids.size(); i++) {
            Node *k = tr->kids[i];
            bool on = true;
            if (Node *e = find(k, "Enabled")) parse_bool(e->text, &on);
            if (!on || trigger_type(k) != type) continue;
            if (type == TT_LOGON) {   /* a trigger for another user does not fire (one user per prefix; SIDs are ours) */
                std::string u = text(k, "UserId");
                size_t bs = u.rfind('\\');
                std::string name = bs == std::string::npos ? u : u.substr(bs + 1);
                if (!u.empty() && u.compare(0, 4, "S-1-") && strcasecmp(name.c_str(), me.c_str())) continue;
            }
            int64_t d = 0;
            if (has(k, "Delay")) parse_duration(text(k, "Delay"), &d);
            if (delay < 0 || d < delay) delay = d;
        }
        if (delay >= 0) pending.push_back(Pending{ t.first, mono_s() + delay, false });
        node_unref(t.second);
    }
}

void reap(void)
{
    typedef DWORD (WINAPI *wait_t)(HANDLE, DWORD);
    for (size_t k = 0; k < running.size();) {
        Inst *in = running[k];
        if (in->async_act && in->async_act->done.load(std::memory_order_acquire)) {
            if (in->async_act->done_fd >= 0) { uint64_t v; (void)tt_read_some_fd(in->async_act->done_fd, &v, sizeof v); }
            if (in->async_act->thread) {
                ((wait_t)TT_CACHED_FN("kernel32", "WaitForSingleObject"))(in->async_act->thread, 5000);
                close_handle(in->async_act->thread);
                in->async_act->thread = nullptr;
            }
            HRESULT ahr = in->async_act->done_hr;
            in->async_act.reset();
            if (!in->stopping) {
                in->result = ahr;
                in->action++;
                if (ahr >= 0 && start_action(in)) { k++; continue; }
            }
            std::string path = in->path;
            finish(in);
            for (size_t q = 0; q < queued.size(); q++)
                if (!strcasecmp(queued[q].first.c_str(), path.c_str())) {
                    auto next = queued[q]; queued.erase(queued.begin() + (long)q);
                    start_task(next.first, next.second, QUEUED, 0, nullptr);
                    break;
                }
            k = 0;
            continue;
        }
        if (in->proc && ((wait_t)TT_CACHED_FN("kernel32", "WaitForSingleObject"))(in->proc, 0) == 0) {
            DWORD code = 0;
            ((BOOL (WINAPI *)(HANDLE, DWORD *))TT_CACHED_FN("kernel32", "GetExitCodeProcess"))(in->proc, &code);
            close_handle(in->proc); in->proc = nullptr;
            if (in->pidfd >= 0) { close(in->pidfd); in->pidfd = -1; }
            if (!in->stopping) {
                in->result = (HRESULT)code;
                in->action++;
                if (start_action(in)) { k++; continue; }
            }
            std::string path = in->path;
            finish(in);
            /* the queue (MultipleInstancesPolicy Queue): the next run of this task */
            for (size_t q = 0; q < queued.size(); q++)
                if (!strcasecmp(queued[q].first.c_str(), path.c_str())) {
                    auto next = queued[q]; queued.erase(queued.begin() + (long)q);
                    start_task(next.first, next.second, QUEUED, 0, nullptr);
                    break;
                }
            k = 0;
            continue;
        }
        const int64_t limit_ms = in->limit > INT64_MAX / 1000 ? INT64_MAX : in->limit * 1000;
        if (!in->stopping && in->limit > 0 && mono_ms() - in->mono_start >= limit_ms) {
            TT_TRACE("task %s: execution time limit\n", in->path.c_str());
            if (setting(in->task, "AllowHardTerminate", true)) terminate(in, SCHED_S_TASK_TERMINATED);
            else in->limit = 0;
        }
        k++;
    }
}

void serve(int c)
{
    if (!tt_hb_peer_ok(c)) { TT_TRACE("Schedule: a connection from another user or a program that is not Titania refused\n"); return; }   /* H1 */
    std::string line;
    if (!read_line(c, &line, 2000)) return;
    std::vector<std::string> f;
    size_t s = 0;
    for (;;) { size_t e = line.find('\t', s); f.push_back(line.substr(s, e == std::string::npos ? std::string::npos : e - s)); if (e == std::string::npos) break; s = e + 1; }
    char b[64];
    if (f[0] != PROTO_TAG) { snprintf(b, sizeof b, "badproto\t%d\n", PROTO); write_all(c, b); return; }
    f.erase(f.begin());
    if (f.empty()) return;
    std::string reply = "ok";
    if (f[0] == "reload") reload(last_tick);
    else if (f[0] == "registered" && f.size() > 1) { reload(last_tick); add_event_triggers(TT_REGISTRATION, f[1]); }
    else if (f[0] == "run" && f.size() > 2) {
        std::string guid;
        HRESULT hr = start_task(f[1], std::vector<std::string>(f.begin() + 3, f.end()), ON_DEMAND, (LONG)strtol(f[2].c_str(), nullptr, 10), &guid);
        if (hr) { snprintf(b, sizeof b, "err\t%08x", (unsigned)hr); reply = b; }
        else reply = "ok\t" + guid;
    } else if (f[0] == "stop" && f.size() > 1) {
        for (Inst *i : running) if (!strcasecmp(i->path.c_str(), f[1].c_str()) && !i->stopping) terminate(i, SCHED_S_TASK_TERMINATED);
        queued.erase(std::remove_if(queued.begin(), queued.end(), [&](auto &q) { return !strcasecmp(q.first.c_str(), f[1].c_str()); }), queued.end());
    } else if (f[0] == "stopi" && f.size() > 1) {
        bool found = false;
        for (Inst *i : running) if (i->guid == f[1] && !i->stopping) { terminate(i, SCHED_S_TASK_TERMINATED); found = true; }
        if (!found) { snprintf(b, sizeof b, "err\t%08x", (unsigned)SCHED_E_TASK_NOT_RUNNING); reply = b; }
    } else { snprintf(b, sizeof b, "err\t%08x", (unsigned)E_INVALIDARG); reply = b; }
    write_all(c, reply + "\n");
}

/* another process of the prefix is there (the session) */
/* a program of the user's session runs (the service hosts, session 0, do not keep each other alive) */
bool program_runs(void)
{
    DWORD me = (DWORD)getpid();
    for (auto &p : tt_proclist()) if (p.pid != me && p.session && !tt_is_passive_explorer(p)) return true;
    return false;
}
bool session_alive(void) { return tt_services_session_alive(); }   /* ... or starts (bug: a program that still loaded did not count) */

/* M4: what "boot" and "logon" are for a prefix. Boot: the first session since the host booted (its boot id, kept in
 * the prefix). Logon: the first session since the user logged in to the host, once per login (a marker in the user's
 * private runtime directory, which ends with the login), not every session: a logon-triggered updater (Edge, Google,
 * EA, Ubisoft) does not run at every game start. Without a private runtime directory there is no logon. */
std::string boot_id(void)
{
    char b[64] = "";
    int fd;
    do { fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    ssize_t n = -1;
    if (fd >= 0) {
        do { n = read(fd, b, sizeof b - 1); } while (n < 0 && errno == EINTR);
        close(fd);
    }
    std::string r(b, n > 0 ? (size_t)n : 0);
    while (!r.empty() && isspace((unsigned char)r.back())) r.pop_back();
    return r;
}
/* the file `path` did not hold `id` (now it does) */
bool first_in(const std::string &path, const std::string &id)
{
    if (id.empty()) return false;
    char b[128] = "";
    int fd = tt_open_regular_ro(path.c_str(), nullptr, /*nofollow=*/true);
    size_t n = 0;
    if (fd >= 0) {
        if (!tt_read_all_fd(fd, b, sizeof b - 1, &n)) n = 0;
        close(fd);
    }
    if (n > 0 && std::string(b, n) == id) return false;
    return tt_write_file_atomic(path.c_str(), id.data(), id.size(), 0600, false);
}
bool first_since(const char *name, const std::string &id) { return first_in(state_dir(nullptr) + "/" + name, id); }
bool first_logon(void)
{
    sockaddr_un a; socklen_t l;
    if (!engine_addr(&a, &l)) return false;
    /* the marker holds the prefix's instance id: a prefix made again at the same inode is another prefix */
    std::string idf = state_dir(nullptr) + "/instance", id;
    {
        char b[64] = "";
        int fd = tt_open_regular_ro(idf.c_str(), nullptr, /*nofollow=*/true);
        size_t n = 0;
        if (fd >= 0) {
            if (!tt_read_all_fd(fd, b, sizeof b - 1, &n)) n = 0;
            close(fd);
        }
        if (n > 0) id.assign(b, n);
    }
    if (id.empty()) {
        id = new_guid();
        int fd;
        do { fd = open(idf.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) { if (!tt_write_all_fd(fd, id.data(), id.size())) id.clear(); close(fd); }
    }
    return first_in(std::string(a.sun_path) + ".logon", id);
}

void *status_handle;
void set_status(DWORD state, DWORD exit_code)
{
    /* the controls Windows 26100's Schedule service reports while running (STOP | SHUTDOWN | POWEREVENT | SESSIONCHANGE |
     * TIMECHANGE | 0x1000); the handler answers what it does not act on with ERROR_CALL_NOT_IMPLEMENTED */
    DWORD st[7] = { 0x10, state, state == 4 ? 0x12C5u : 0u, exit_code, 0, 0, 0 };
    ((BOOL (WINAPI *)(void *, const DWORD *))TT_CACHED_FN("advapi32", "SetServiceStatus"))(status_handle, st);
}
int stop_ev_fd = -1;   /* eventfd: wakes service_main() immediately on STOP control */
WINAPI DWORD control(DWORD code, DWORD, void *, void *)
{
    if (code == 1 /* STOP */) {
        stop_requested.store(true, std::memory_order_release);
        int fd = __atomic_load_n(&stop_ev_fd, __ATOMIC_ACQUIRE);
        if (fd >= 0) { uint64_t one = 1; (void)tt_write_all_fd(fd, &one, sizeof one); }
        return 0;
    }
    return code == 4 ? 0 : 120;   /* INTERROGATE; ERROR_CALL_NOT_IMPLEMENTED */
}

/* ================================================================== schedsvc RPC (atsvc & ITaskSchedulerService) */
struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };

static constexpr DWORD APE_AT_ID_NOT_FOUND_ = 0x00000ede;
static constexpr DWORD SCH_FLAG_STATE_      = 0x10000000;
static constexpr DWORD TASK_STATE_UNKNOWN_  = 0;
static constexpr DWORD TASK_STATE_DISABLED_ = 1;
static constexpr DWORD TASK_STATE_READY_    = 3;
static constexpr DWORD TASK_STATE_RUNNING_  = 4;
static constexpr HRESULT E_ACCESSDENIED_HR  = (HRESULT)0x80070005;

struct NdrReader {
    const uint8_t *buf;
    size_t len, pos = 0;
    bool ok = true;
    NdrReader(const void *p, size_t n) : buf((const uint8_t *)p), len(n) { if (!p && n) ok = false; }
    bool align(size_t a) {
        if (!ok) return false;
        size_t n = (pos + a - 1) & ~(a - 1);
        if (n < pos || n > len) { ok = false; return false; }
        pos = n;
        return true;
    }
    bool bytes(void *dst, size_t n) {
        if (!ok || n > len - pos) { ok = false; return false; }
        if (n) memcpy(dst, buf + pos, n);
        pos += n;
        return true;
    }
    uint8_t u8() { uint8_t v = 0; bytes(&v, 1); return v; }
    uint16_t u16() { uint16_t v = 0; align(2); bytes(&v, 2); return v; }
    uint32_t u32() { uint32_t v = 0; align(4); bytes(&v, 4); return v; }
    GUID guid() { GUID g = {}; align(4); bytes(&g, sizeof g); return g; }
    SYSTEMTIME_ systime() { SYSTEMTIME_ st = {}; align(2); bytes(&st, sizeof st); return st; }
    bool wstring(std::string *out) {
        out->clear();
        uint32_t mx = u32(), off = u32(), act = u32();
        if (!ok || act > mx || off > mx - act) { ok = false; return false; }
        size_t byte_len = 0, wlen = 0;
        if (!tt::checked_mul((size_t)act, sizeof(WCHAR), &byte_len) || byte_len > len - pos ||
            !tt::checked_add((size_t)act, (size_t)1, &wlen)) { ok = false; return false; }
        std::vector<WCHAR> w;
        if (!tt::try_vec_grow(w, wlen)) { ok = false; return false; }
        w.assign(wlen, 0);
        if (byte_len) memcpy(w.data(), buf + pos, byte_len);
        pos += byte_len;
        char *s = tt_w2u(w.data(), -1);
        if (s) {
            size_t slen = strlen(s);
            if (!tt::try_str_reserve(*out, slen)) { free(s); ok = false; return false; }
            out->assign(s, slen);
            free(s);
        } else if (w[0]) {
            ok = false;
            return false;
        }
        return true;
    }
    bool unique_wstring(bool *present, std::string *out) {
        uint32_t ref = u32();
        if (!ok) return false;
        if (!ref) { if (present) *present = false; out->clear(); return true; }
        if (present) *present = true;
        return wstring(out);
    }
};

struct NdrWriter {
    std::vector<uint8_t> buf;
    uint32_t next_ref = 0x00020000u;
    uint32_t new_ref() { uint32_t r = next_ref; next_ref += 4; return r; }
    void align(size_t a) { while (buf.size() & (a - 1)) buf.push_back(0); }
    void bytes(const void *src, size_t n) {
        if (!n) return;
        const uint8_t *p = (const uint8_t *)src;
        buf.insert(buf.end(), p, p + n);
    }
    void u8(uint8_t v) { buf.push_back(v); }
    void u16(uint16_t v) { align(2); bytes(&v, 2); }
    void u32(uint32_t v) { align(4); bytes(&v, 4); }
    void guid(const GUID &g) { align(4); bytes(&g, sizeof g); }
    void systime(const SYSTEMTIME_ &st) { align(2); bytes(&st, sizeof st); }
    void wstring(const std::string &s) {
        WCHAR *w = tt_u2w(s.c_str(), -1);
        size_t n = w ? tt_wcslen(w) : 0;
        uint32_t cnt = (uint32_t)(n + 1);
        u32(cnt); u32(0); u32(cnt);
        if (w) { bytes(w, (size_t)cnt * 2); free(w); }
        else { WCHAR nul = 0; bytes(&nul, 2); }
    }
    void unique_wstring(const std::string *s) {
        if (!s) { u32(0); return; }
        u32(new_ref());
        wstring(*s);
    }
};

void rpc_raise(DWORD code)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))TT_CACHED_FN("kernel32", "RaiseException"))(code, 0, 0, nullptr);
}
void rpc_send_reply(RPC_MESSAGE_ *msg, const NdrWriter &w)
{
    msg->BufferLength = (unsigned)w.buf.size();
    if (((LONG (WINAPI *)(RPC_MESSAGE_ *))TT_CACHED_FN("rpcrt4", "I_RpcGetBuffer"))(msg) != 0) {
        rpc_raise(ndr::RPC_S_OUT_OF_MEMORY);
        return;
    }
    if (!w.buf.empty()) memcpy(msg->Buffer, w.buf.data(), w.buf.size());
}
bool rpc_valid_sddl(const std::string &sd)
{
    if (sd.empty()) return true;
    for (unsigned char c : sd) if (c == '\r' || c == '\n' || c == '\0') return false;
    if (sd.find(':') == std::string::npos) return false;
    void *raw = nullptr; ULONG len = 0;
    auto cvt = (BOOL (WINAPI *)(const char *, DWORD, void **, ULONG *))TT_CACHED_FN("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorA");
    if (!cvt || !cvt(sd.c_str(), 1, &raw, &len)) return false;
    if (raw) ((void *(WINAPI *)(void *))TT_CACHED_FN("kernel32", "LocalFree"))(raw);
    return true;
}
void time_to_systime(int64_t t, SYSTEMTIME_ *out)
{
    memset(out, 0, sizeof *out);
    struct tm tm = {};
    if (!tt_localtime64(t, &tm)) return;
    out->wYear = (WORD)(tm.tm_year + 1900);
    out->wMonth = (WORD)(tm.tm_mon + 1);
    out->wDayOfWeek = (WORD)tm.tm_wday;
    out->wDay = (WORD)tm.tm_mday;
    out->wHour = (WORD)tm.tm_hour;
    out->wMinute = (WORD)tm.tm_min;
    out->wSecond = (WORD)tm.tm_sec;
}

/* ---- atsvc (1ff70682-0a51-30e8-076d-740be8cee98b v1.0) ---- */
struct AtJob {
    DWORD id = 0;
    DWORD job_time = 0;
    DWORD days_of_month = 0;
    uint8_t days_of_week = 0;
    uint8_t flags = 0;
    std::string command;
};
pthread_mutex_t g_at_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<DWORD, AtJob> *g_at_jobs;
DWORD g_at_next_id = 1;

bool ensure_at_jobs_locked() { if (!g_at_jobs) g_at_jobs = new (std::nothrow) std::map<DWORD, AtJob>; return g_at_jobs != nullptr; }

WINAPI void rpc_NetrJobAdd(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string server, cmd;
    bool has_srv = false;
    if (!r.unique_wstring(&has_srv, &server)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t jtime = r.u32(), dom = r.u32();
    uint8_t dow = r.u8(), fl = r.u8();
    uint32_t cmd_ref = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    if (cmd_ref && !r.wstring(&cmd)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    DWORD job_id = 0, err = 0;
    if (!cmd_ref || cmd.empty()) {
        err = 87 /* ERROR_INVALID_PARAMETER */;
    } else {
        tt::ScopedLock lk(g_at_lock);
        if (!ensure_at_jobs_locked() || g_at_jobs->size() >= (size_t)UINT32_MAX ||
            !tt::try_alloc_probe(sizeof(AtJob) + 64u)) {
            err = 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        } else {
            if (!g_at_next_id) g_at_next_id = 1;
            while (g_at_jobs->count(g_at_next_id)) { if (!++g_at_next_id) g_at_next_id = 1; }
            job_id = g_at_next_id++;
            (*g_at_jobs)[job_id] = AtJob{ job_id, jtime, dom, dow, fl, std::move(cmd) };
        }
    }
    NdrWriter w;
    w.u32(job_id);
    w.u32(err);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_NetrJobDel(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string server;
    if (!r.unique_wstring(nullptr, &server)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t min_id = r.u32(), max_id = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    DWORD err = APE_AT_ID_NOT_FOUND_;
    if (min_id <= max_id) {
        tt::ScopedLock lk(g_at_lock);
        if (ensure_at_jobs_locked()) {
            bool deleted = false;
            for (auto it = g_at_jobs->lower_bound(min_id); it != g_at_jobs->end() && it->first <= max_id; ) {
                it = g_at_jobs->erase(it);
                deleted = true;
            }
            if (deleted) err = 0;
        }
    }
    NdrWriter w;
    w.u32(err);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_NetrJobEnum(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string server;
    if (!r.unique_wstring(nullptr, &server)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t in_cnt = r.u32(), in_buf_ref = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    if (in_buf_ref) {
        uint32_t mx = r.u32();
        /* Each wire element carries at least 18 bytes (3*u32 + 2*u8 + u32). */
        if (!r.ok || mx != in_cnt || (size_t)mx > (r.len - r.pos) / 16u) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
        std::vector<uint32_t> refs;
        if (!tt::try_vec_grow(refs, mx)) { rpc_raise(ndr::RPC_S_OUT_OF_MEMORY); return; }
        refs.resize(mx);
        for (uint32_t i = 0; i < mx; i++) {
            r.u32(); r.u32(); r.u32(); r.u8(); r.u8(); refs[i] = r.u32();
            if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
        }
        std::string tmp;
        for (uint32_t i = 0; i < mx; i++) if (refs[i] && !r.wstring(&tmp)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    }
    uint32_t pref_max = r.u32();
    uint32_t resume_ref = r.u32(), resume = 0;
    if (resume_ref) resume = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::vector<AtJob> all;
    bool oom = false;
    {
        tt::ScopedLock lk(g_at_lock);
        if (ensure_at_jobs_locked()) {
            if (!tt::try_vec_grow(all, g_at_jobs->size())) oom = true;
            else for (const auto &kv : *g_at_jobs) all.push_back(kv.second);
        }
    }
    if (oom) {
        NdrWriter w;
        w.u32(0); w.u32(0); w.u32(0);
        if (resume_ref) { w.u32(w.new_ref()); w.u32(resume); } else w.u32(0);
        w.u32(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        rpc_send_reply(msg, w);
        return;
    }
    uint32_t total = (uint32_t)all.size();
    std::vector<AtJob> out;
    size_t used = 0;
    bool more = false;
    for (uint32_t i = resume; i < total; i++) {
        size_t est = 32 + (all[i].command.size() + 1) * 2;
        if (pref_max != 0xFFFFFFFFu && !out.empty() && used + est > pref_max) { more = true; break; }
        if (!tt::try_vec_grow(out, out.size() + 1u)) {
            NdrWriter w;
            w.u32(0); w.u32(0); w.u32(0);
            if (resume_ref) { w.u32(w.new_ref()); w.u32(resume); } else w.u32(0);
            w.u32(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            rpc_send_reply(msg, w);
            return;
        }
        out.push_back(all[i]);
        used += est;
    }
    uint32_t next_resume = more ? (resume + (uint32_t)out.size()) : 0;
    DWORD err = more ? 234u /* ERROR_MORE_DATA */ : 0u;

    NdrWriter w;
    w.u32((uint32_t)out.size());
    if (out.empty()) {
        w.u32(0);
    } else {
        w.u32(w.new_ref());
        w.u32((uint32_t)out.size());
        for (const auto &j : out) {
            w.u32(j.id);
            w.u32(j.job_time);
            w.u32(j.days_of_month);
            w.u8(j.days_of_week);
            w.u8(j.flags);
            w.u32(w.new_ref());
        }
        for (const auto &j : out) w.wstring(j.command);
    }
    w.u32(total);
    if (resume_ref) { w.u32(w.new_ref()); w.u32(next_resume); }
    else w.u32(0);
    w.u32(err);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_NetrJobGetInfo(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string server;
    if (!r.unique_wstring(nullptr, &server)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t job_id = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    AtJob job;
    bool found = false;
    {
        tt::ScopedLock lk(g_at_lock);
        if (ensure_at_jobs_locked()) {
            auto it = g_at_jobs->find(job_id);
            if (it != g_at_jobs->end()) { job = it->second; found = true; }
        }
    }
    NdrWriter w;
    if (!found) {
        w.u32(0);
        w.u32(APE_AT_ID_NOT_FOUND_);
    } else {
        w.u32(w.new_ref());
        w.u32(job.job_time);
        w.u32(job.days_of_month);
        w.u8(job.days_of_week);
        w.u8(job.flags);
        w.u32(w.new_ref());
        w.wstring(job.command);
        w.u32(0);
    }
    rpc_send_reply(msg, w);
}

/* ---- ITaskSchedulerService (86d35949-83c9-4044-b424-db363231fd0c v1.0) ---- */
void write_task_names(NdrWriter &w, const std::vector<std::string> &names)
{
    w.u32((uint32_t)names.size());
    if (names.empty()) { w.u32(0); return; }
    w.u32(w.new_ref());
    w.u32((uint32_t)names.size());
    for (size_t i = 0; i < names.size(); i++) w.u32(w.new_ref());
    for (const auto &s : names) w.wstring(s);
}

WINAPI void rpc_SchRpcHighestVersion(RPC_MESSAGE_ *msg)
{
    NdrWriter w;
    w.u32(0x00010006u); /* Win10 1709+ / Win11 */
    w.u32((uint32_t)S_OK);
    rpc_send_reply(msg, w);
}

struct RegReq {
    bool has_path = false, has_sddl = false, has_pw = false;
    uint32_t flags = 0, logon_type = 0;
    std::string path, xml, sddl, usr, cred_pw;
};
bool parse_register_req(NdrReader &r, RegReq *q)
{
    if (!r.unique_wstring(&q->has_path, &q->path) || !r.wstring(&q->xml)) return false;
    q->flags = r.u32();
    if (!r.unique_wstring(&q->has_sddl, &q->sddl)) return false;
    q->logon_type = r.u32();
    uint32_t n_creds = r.u32(), creds_ref = r.u32();
    if (!r.ok) return false;
    if (creds_ref) {
        uint32_t mx = r.u32();
        if (!r.ok || mx != n_creds || mx > 256u) return false;
        std::vector<std::pair<uint32_t, uint32_t>> crefs(mx);
        for (uint32_t i = 0; i < mx; i++) {
            crefs[i].first = r.u32();
            crefs[i].second = r.u32();
            r.u32(); /* flags */
            if (!r.ok) return false;
        }
        for (uint32_t i = 0; i < mx; i++) {
            std::string u, pw;
            tt_wipe_on_exit<std::string> wipe_pw{ pw };
            if (crefs[i].first && !r.wstring(&u)) return false;
            if (crefs[i].second && !r.wstring(&pw)) return false;
            if (i == 0) {
                if (!u.empty()) q->usr = u;
                if (crefs[i].second) { q->has_pw = true; q->cred_pw = pw; }
            }
        }
    }
    return true;
}

WINAPI void rpc_SchRpcRegisterTask(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    RegReq q;
    if (!parse_register_req(r, &q)) {
        tt_wipe(q.cred_pw);
        rpc_raise(ndr::RPC_X_BAD_STUB_DATA);
        return;
    }
    tt_wipe_on_exit<std::string> wipe_cred_pw{ q.cred_pw };

    std::string actual;
    Node *task = nullptr;
    HRESULT hr = parse_task(q.xml, &task);
    if (hr == S_OK) {
        hr = register_task("\\", q.has_path ? q.path : "", task, (LONG)q.flags, q.usr, (int)q.logon_type,
                           q.has_sddl ? q.sddl : "", &actual, true, q.has_pw, q.cred_pw);
        node_unref(task);
    }
    NdrWriter w;
    if (hr == S_OK && !(q.flags & 1u /* TASK_VALIDATE_ONLY */) && !actual.empty())
        w.unique_wstring(&actual);
    else
        w.unique_wstring(nullptr);
    w.u32(0); /* xml_error_info = NULL */
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcRetrieveTask(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path, langs;
    if (!r.wstring(&path) || !r.wstring(&langs)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    (void)r.u32(); /* *n_languages */
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::vector<std::string> parts;
    HRESULT hr = split_path("\\", path, &parts);
    std::string xml;
    if (hr == S_OK) {
        if (parts.empty()) hr = TS_HR_WIN32(2);
        else {
            bool is_dir = false;
            std::string h = host_path(parts, &is_dir);
            if (h.empty() || is_dir) hr = TS_HR_WIN32(2);
            else {
                Node *t = nullptr;
                hr = load_task(h, &t);
                if (hr == S_OK) { xml = write_xml(t); node_unref(t); }
            }
        }
    }
    NdrWriter w;
    w.unique_wstring(hr == S_OK ? &xml : nullptr);
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcCreateFolder(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path, sddl;
    bool has_sddl = false;
    if (!r.wstring(&path) || !r.unique_wstring(&has_sddl, &sddl)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t flags = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    HRESULT hr = S_OK;
    if (flags != 0 || (has_sddl && !rpc_valid_sddl(sddl))) {
        hr = E_INVALIDARG;
    } else {
        std::vector<std::string> parts;
        hr = split_path("\\", path, &parts);
        if (hr == S_OK) {
            if (parts.empty()) {
                hr = TS_HR_WIN32(183 /* ERROR_ALREADY_EXISTS */);
            } else {
                bool is_dir = false;
                std::string existing = host_path(parts, &is_dir);
                if (!existing.empty()) {
                    hr = TS_HR_WIN32(183 /* ERROR_ALREADY_EXISTS */);
                } else {
                    std::string at = tasks_dir();
                    int dirfd = -1;
                    if (!at.empty()) do { dirfd = open(at.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (dirfd < 0 && errno == EINTR);
                    if (dirfd < 0) hr = at.empty() ? TS_HR_WIN32(206) : TS_HR_WIN32(5);
                    std::vector<std::string> created;
                    for (size_t i = 0; hr == S_OK && i < parts.size(); i++) {
                        std::vector<std::string> sub(parts.begin(), parts.begin() + (long)i + 1);
                        std::string x = host_path(sub, &is_dir);
                        if (!x.empty() && !is_dir) { hr = TS_HR_WIN32(3 /* ERROR_PATH_NOT_FOUND */); break; }
                        int next_fd = -1;
                        if (x.empty()) {
                            /* Never ignore EEXIST: a pre-existing symlink or non-dir entry must fail, not traverse out of Tasks */
                            if (mkdirat(dirfd, parts[i].c_str(), 0755) != 0) {
                                hr = TS_HR_WIN32(5 /* ERROR_ACCESS_DENIED */);
                                break;
                            }
                            x = at + "/" + parts[i];
                            do { next_fd = openat(dirfd, parts[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next_fd < 0 && errno == EINTR);
                            if (next_fd < 0) {
                                unlinkat(dirfd, parts[i].c_str(), AT_REMOVEDIR);
                                hr = TS_HR_WIN32(5);
                                break;
                            }
                            created.push_back(x);
                        } else {
                            parts[i] = sub[i];
                            do { next_fd = openat(dirfd, parts[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next_fd < 0 && errno == EINTR);
                            if (next_fd < 0) { hr = TS_HR_WIN32(5); break; }
                        }
                        close(dirfd);
                        dirfd = next_fd;
                        at = x;
                    }
                    if (dirfd >= 0) close(dirfd);
                    if (hr == S_OK && has_sddl && !sddl.empty() && !set_folder_sd(join_path(parts), sddl)) hr = TS_HR_WIN32(5);   /* (never a folder without its descriptor) */
                    if (hr != S_OK) for (size_t k = created.size(); k-- > 0;) rmdir(created[k].c_str());
                }
            }
        }
    }
    NdrWriter w;
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcSetSecurity(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path, sddl;
    if (!r.wstring(&path) || !r.wstring(&sddl)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t flags = r.u32();
    (void)flags;
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    HRESULT hr = S_OK;
    if (!rpc_valid_sddl(sddl)) {
        hr = E_INVALIDARG;
    } else {
        std::vector<std::string> parts;
        hr = split_path("\\", path, &parts);
        if (hr == S_OK) {
            bool is_dir = false;
            std::string h = host_path(parts, &is_dir);
            if (h.empty()) hr = TS_HR_WIN32(2);
            else if (is_dir) { if (!set_folder_sd(join_path(parts), sddl)) hr = TS_HR_WIN32(5); }
            else {
                std::string tp = join_path(parts);
                hr = may_change(tp);
                if (hr == S_OK) {
                    StateLock lk;
                    if (lk.fd < 0) hr = TS_HR_WIN32(5);
                    else {
                        TaskState st = load_state(tp);
                        st.sd = sddl;
                        if (!save_state(tp, st)) hr = TS_HR_WIN32(5);
                    }
                }
            }
        }
    }
    NdrWriter w;
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcGetSecurity(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    (void)r.u32(); /* flags */
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::vector<std::string> parts;
    HRESULT hr = split_path("\\", path, &parts);
    std::string sd;
    if (hr == S_OK) {
        bool is_dir = false;
        std::string h = host_path(parts, &is_dir);
        if (h.empty()) hr = TS_HR_WIN32(2);
        else {
            std::string tp = join_path(parts);
            sd = is_dir ? folder_sd(tp) : load_state(tp).sd;
            if (sd.empty()) sd = "D:AI(A;;FA;;;BA)(A;;FA;;;SY)";
        }
    }
    NdrWriter w;
    w.unique_wstring(hr == S_OK ? &sd : nullptr);
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

void schrpc_enum_common(RPC_MESSAGE_ *msg, bool want_dirs)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t flags = r.u32(), start_index = r.u32(), n_req = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::vector<std::string> out;
    HRESULT hr = S_OK;
    if (flags & ~1u /* TASK_ENUM_HIDDEN */) {
        hr = E_INVALIDARG;
    } else {
        std::vector<std::string> parts;
        hr = split_path("\\", path, &parts);
        if (hr == S_OK) {
            bool is_dir = false;
            std::string h = host_path(parts, &is_dir);
            if (h.empty() || !is_dir) {
                hr = TS_HR_WIN32(2 /* ERROR_FILE_NOT_FOUND */);
            } else {
                std::vector<std::string> items;
                if (want_dirs) {
                    list_dir(h, &items, nullptr);
                } else {
                    std::vector<std::string> files;
                    list_dir(h, nullptr, &files);
                    for (const auto &fn_name : files) {
                        if (!(flags & 1u)) {
                            Node *t = nullptr;
                            if (load_task(h + "/" + fn_name, &t) == S_OK) {
                                bool hidden = setting(t, "Hidden", false);
                                node_unref(t);
                                if (hidden) continue;
                            }
                        }
                        items.push_back(fn_name);
                    }
                }
                std::sort(items.begin(), items.end());
                uint32_t total = (uint32_t)items.size();
                if (start_index >= total) {
                    hr = (start_index == 0) ? S_OK : S_FALSE;
                } else {
                    uint32_t avail = total - start_index;
                    uint32_t take = (n_req == 0 || avail < n_req) ? avail : n_req;
                    out.assign(items.begin() + start_index, items.begin() + start_index + take);
                    start_index += take;
                    hr = (n_req == 0 || avail < n_req) ? S_OK : S_FALSE;
                }
            }
        }
    }
    NdrWriter w;
    w.u32(start_index);
    write_task_names(w, out);
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}
WINAPI void rpc_SchRpcEnumFolders(RPC_MESSAGE_ *msg) { schrpc_enum_common(msg, true); }
WINAPI void rpc_SchRpcEnumTasks(RPC_MESSAGE_ *msg) { schrpc_enum_common(msg, false); }

WINAPI void rpc_SchRpcEnumInstances(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    bool has_path = false;
    std::string path;
    if (!r.unique_wstring(&has_path, &path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    (void)r.u32(); /* flags */
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::string filter;
    HRESULT hr = S_OK;
    if (has_path && !path.empty()) {
        std::vector<std::string> parts;
        hr = split_path("\\", path, &parts);
        if (hr == S_OK) filter = join_path(parts);
    }
    std::vector<GUID> guids;
    if (hr == S_OK) {
        for (const auto &in : instances(filter)) {
            GUID g = {};
            if (tt_guid_parse_a(in.guid.data(), in.guid.size(), &g)) guids.push_back(g);
        }
    }
    NdrWriter w;
    w.u32((uint32_t)guids.size());
    if (guids.empty()) { w.u32(0); }
    else {
        w.u32(w.new_ref());
        w.u32((uint32_t)guids.size());
        for (const auto &g : guids) w.guid(g);
    }
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcGetInstanceInfo(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    GUID want = r.guid();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::string want_s = tt_guid_format_a(want);
    bool found = false;
    Instance inst;
    for (const auto &in : instances("")) {
        if (!strcasecmp(in.guid.c_str(), want_s.c_str())) { inst = in; found = true; break; }
    }
    NdrWriter w;
    if (!found) {
        w.unique_wstring(nullptr); /* path */
        w.u32(TASK_STATE_UNKNOWN_);
        w.unique_wstring(nullptr); /* action */
        w.unique_wstring(nullptr); /* info */
        w.u32(0); w.u32(0);        /* n_instances, instances */
        w.u32(0);                  /* pid */
        w.u32((uint32_t)SCHED_E_TASK_NOT_RUNNING);
    } else {
        std::string empty;
        w.unique_wstring(&inst.path);
        w.u32(TASK_STATE_RUNNING_);
        w.unique_wstring(&inst.action);
        w.unique_wstring(&empty);
        w.u32(1); w.u32(w.new_ref()); w.u32(1); w.guid(want);
        w.u32(tt_win_id(inst.pid));
        w.u32((uint32_t)S_OK);
    }
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcStopInstance(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    GUID g = r.guid();
    (void)r.u32(); /* flags */
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::string rep = request("stopi\t" + tt_guid_format_a(g), false);
    HRESULT hr = S_OK;
    if (rep.empty()) hr = SCHED_E_SERVICE_NOT_RUNNING;
    else if (!rep.compare(0, 4, "err\t")) hr = (HRESULT)strtoul(rep.c_str() + 4, nullptr, 16);
    NdrWriter w;
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcStop(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    bool has_path = false;
    std::string path;
    if (!r.unique_wstring(&has_path, &path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    (void)r.u32(); /* flags */
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    HRESULT hr = S_OK;
    if (has_path && !path.empty()) {
        std::vector<std::string> parts;
        hr = split_path("\\", path, &parts);
        if (hr == S_OK) hr = stop_task(join_path(parts));
    } else {
        for (const auto &in : instances("")) stop_task(in.path);
    }
    NdrWriter w;
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcRun(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path, user;
    if (!r.wstring(&path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t n_args = r.u32(), args_ref = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    std::vector<std::string> args;
    if (args_ref) {
        uint32_t mx = r.u32();
        if (!r.ok || mx != n_args || mx > 256u) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
        std::vector<uint32_t> refs(mx);
        for (uint32_t i = 0; i < mx; i++) refs[i] = r.u32();
        if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
        for (uint32_t i = 0; i < mx; i++) {
            std::string a;
            if (refs[i] && !r.wstring(&a)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
            args.push_back(a);
        }
    }
    uint32_t flags = r.u32();
    (void)r.u32(); /* session_id */
    if (!r.unique_wstring(nullptr, &user) || !r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    GUID g = {};
    std::string gs;
    HRESULT hr = run_task(path, (LONG)flags, args, &gs);
    if (hr == S_OK && !gs.empty()) tt_guid_parse_a(gs.data(), gs.size(), &g);
    NdrWriter w;
    w.guid(g);
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcDelete(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t flags = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    HRESULT hr = S_OK;
    if (flags != 0) {
        hr = E_INVALIDARG;
    } else if (path.empty() || path == "\\") {
        hr = E_ACCESSDENIED_HR;
    } else {
        std::vector<std::string> parts;
        hr = split_path("\\", path, &parts);
        if (hr == S_OK) {
            if (parts.empty()) {
                hr = E_ACCESSDENIED_HR;
            } else {
                bool is_dir = false;
                std::string h = host_path(parts, &is_dir);
                if (h.empty()) {
                    hr = TS_HR_WIN32(2 /* ERROR_FILE_NOT_FOUND */);
                } else if (is_dir) {
                    std::vector<std::string> d, f;
                    list_dir(h, &d, &f);
                    if (!d.empty() || !f.empty()) hr = TS_HR_WIN32(145 /* ERROR_DIR_NOT_EMPTY */);
                    else if (rmdir(h.c_str())) hr = TS_HR_WIN32(5);
                    else set_folder_sd(join_path(parts), "");
                } else {
                    hr = delete_task("\\", join_path(parts));
                }
            }
        }
    }
    NdrWriter w;
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcRename(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path, new_name;
    if (!r.wstring(&path) || !r.wstring(&new_name)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t flags = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    HRESULT hr = S_OK;
    if (flags != 0) {
        hr = E_INVALIDARG;
    } else {
        std::vector<std::string> src_p, dst_p;
        hr = split_path("\\", path, &src_p);
        if (hr == S_OK && src_p.empty()) hr = E_ACCESSDENIED_HR;
        if (hr == S_OK) {
            std::vector<std::string> parent(src_p.begin(), src_p.end() - 1);
            hr = split_path(join_path(parent), new_name, &dst_p);
            if (hr == S_OK && dst_p.empty()) hr = E_INVALIDARG;
        }
        if (hr == S_OK) {
            bool sdir = false, ddir = false;
            std::string sh = host_path(src_p, &sdir);
            if (sh.empty()) hr = TS_HR_WIN32(2);
            else if (!host_path(dst_p, &ddir).empty()) hr = TS_HR_WIN32(183);
            else {
                std::vector<std::string> sparent(src_p.begin(), src_p.end() - 1);
                std::vector<std::string> dparent(dst_p.begin(), dst_p.end() - 1);
                bool spdir = false, dpdir = false;
                std::string sph = host_path(sparent, &spdir);
                std::string dph = host_path(dparent, &dpdir);
                if (sph.empty() || !spdir || dph.empty() || !dpdir) hr = TS_HR_WIN32(3);
                else {
                    /* Reject any existing destination entry (including symlinks/non-regular files) case-insensitively */
                    bool dst_conflict = false;
                    if (DIR *dd = opendir(dph.c_str())) {
                        while (dirent *e = readdir(dd)) {
                            if (!strcasecmp(e->d_name, dst_p.back().c_str())) { dst_conflict = true; break; }
                        }
                        closedir(dd);
                    }
                    struct stat dst_st;
                    std::string dh = dph + "/" + dst_p.back();
                    if (dst_conflict || lstat(dh.c_str(), &dst_st) == 0) {
                        hr = TS_HR_WIN32(183 /* ERROR_ALREADY_EXISTS */);
                    } else {
                        std::string old_tp = join_path(src_p), new_tp = join_path(dst_p);
                        if (!sdir && (hr = may_change(old_tp)) != S_OK) {}
                        else {
                            int sdfd, ddfd;
                            do { sdfd = open(sph.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (sdfd < 0 && errno == EINTR);
                            do { ddfd = open(dph.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (ddfd < 0 && errno == EINTR);
                            if (sdfd < 0 || ddfd < 0) {
                                hr = TS_HR_WIN32(5);
                            } else if (renameat2(sdfd, src_p.back().c_str(), ddfd, dst_p.back().c_str(), RENAME_NOREPLACE) != 0) {
                                hr = (errno == EEXIST) ? TS_HR_WIN32(183 /* ERROR_ALREADY_EXISTS */) : TS_HR_WIN32(5);
                            } else if (!sdir) {
                                {
                                    StateLock lk;
                                    bool moved_state = false;
                                    if (lk.fd >= 0) {
                                        TaskState st = load_state(old_tp);
                                        if (save_state(new_tp, st)) { drop_state(old_tp); moved_state = true; }
                                    }
                                    if (!moved_state) {   /* without its hash and rights it is no task: back to the old name, whose state is still there */
                                        hr = TS_HR_WIN32(5);
                                        if (renameat2(ddfd, dst_p.back().c_str(), sdfd, src_p.back().c_str(), RENAME_NOREPLACE) != 0)
                                            tt_log("task %s: its state could not be saved, nor its old name %s given back (errno %d)\n", new_tp.c_str(), old_tp.c_str(), errno);
                                    }
                                }
                                /* Drop StateLock before update_armed()/request("reload") to avoid ABBA with service_main */
                                update_armed();
                                request("reload", false);
                            }
                            if (sdfd >= 0) close(sdfd);
                            if (ddfd >= 0) close(ddfd);
                        }
                    }
                }
            }
        }
    }
    NdrWriter w;
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcScheduledRuntimes(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t start_ref = r.u32();
    SYSTEMTIME_ st_start = {};
    if (start_ref) st_start = r.systime();
    uint32_t end_ref = r.u32();
    SYSTEMTIME_ st_end = {};
    if (end_ref) st_end = r.systime();
    uint32_t flags = r.u32();
    uint32_t n_req = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::vector<SYSTEMTIME_> times;
    std::vector<std::string> parts;
    HRESULT hr = flags ? E_INVALIDARG : split_path("\\", path, &parts);
    if (hr == S_OK) {
        bool is_dir = false;
        std::string h = host_path(parts, &is_dir);
        if (parts.empty() || h.empty() || is_dir) hr = TS_HR_WIN32(2);
        else {
            /* TS-2: match IRegisteredTask::GetRunTimes / Win11 26100 (sweep156, 169, 188) */
            const int64_t first = wall_time(1601, 1, 1, 0, 0, 0) - 1, last = wall_time(30828, 1, 1, 0, 0, 0) - 1;
            int64_t cur = first, lim = last;
            auto bad = [&](uint32_t ref, const SYSTEMTIME_ &s, int64_t *at) {
                if (ref && !s.wYear) *at = first;
                return ref && s.wYear && !parse_systime(&s.wYear, at);
            };
            Node *t = nullptr;
            if (bad(start_ref, st_start, &cur) || bad(end_ref, st_end, &lim)) hr = E_INVALIDARG;
            else hr = load_task(h, &t);
            if (hr == S_OK) {
                const size_t want = n_req ? std::min<size_t>(n_req, 100000) : 65000 / sizeof(SYSTEMTIME_);
                std::vector<std::pair<Node *, int64_t>> each;
                if (Node *tr = find(t, "Triggers"))
                    for (Node *k : tr->kids)
                        if (int y = trigger_type(k); y >= TT_TIME && y <= TT_MONTHLYDOW) each.push_back({ k, INT64_MIN });
                std::vector<int64_t> got;
                while (got.size() <= want) {
                    int64_t best = TS_NEVER;
                    for (auto &[k, at] : each) {
                        if (at <= cur) at = next_fire(k, cur, false, true);
                        if (at > last && at != TS_NEVER && trigger_type(k) == TT_DAILY) at = last;
                        best = std::min(best, at);
                    }
                    if (best > lim) break;
                    for (auto &[k, at] : each) if (at == best) got.push_back(best);
                    cur = best;
                }
                node_unref(t);
                const bool more = got.size() > want;
                if (more) got.resize(want);
                times.reserve(got.size());
                for (int64_t x : got) {
                    SYSTEMTIME_ out_st;
                    time_to_systime(x, &out_st);
                    times.push_back(out_st);
                }
                if (times.empty()) hr = each.empty() ? SCHED_S_TASK_NOT_SCHEDULED : SCHED_S_TASK_NO_MORE_RUNS;
                else hr = more ? S_FALSE : S_OK;
            }
        }
    }
    NdrWriter w;
    w.u32((uint32_t)times.size());
    if (times.empty()) { w.u32(0); }
    else {
        w.u32(w.new_ref());
        w.u32((uint32_t)times.size());
        for (const auto &st : times) w.systime(st);
    }
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcGetLastRunInfo(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path) || !r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    SYSTEMTIME_ last_st = {};
    DWORD last_rc = 0;
    std::vector<std::string> parts;
    HRESULT hr = split_path("\\", path, &parts);
    if (hr == S_OK) {
        bool is_dir = false;
        std::string h = host_path(parts, &is_dir);
        if (parts.empty() || h.empty() || is_dir) hr = TS_HR_WIN32(2);
        else {
            TaskState st = load_state(join_path(parts));
            if (st.last_run) time_to_systime(st.last_run, &last_st);
            last_rc = (DWORD)st.result;
        }
    }
    NdrWriter w;
    w.systime(last_st);
    w.u32(last_rc);
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcGetTaskInfo(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t flags = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    DWORD enabled = 0, state = TASK_STATE_UNKNOWN_;
    std::vector<std::string> parts;
    HRESULT hr = split_path("\\", path, &parts);
    if (hr == S_OK) {
        bool is_dir = false;
        std::string h = host_path(parts, &is_dir);
        if (parts.empty() || h.empty() || is_dir) hr = TS_HR_WIN32(2 /* ERROR_FILE_NOT_FOUND */);
        else {
            Node *t = nullptr;
            hr = load_task(h, &t);
            if (hr == S_OK) {
                bool on = setting(t, "Enabled", true);
                node_unref(t);
                enabled = on ? 1u : 0u;
                if (flags & SCH_FLAG_STATE_) {
                    if (!instances(join_path(parts)).empty()) state = TASK_STATE_RUNNING_;
                    else state = on ? TASK_STATE_READY_ : TASK_STATE_DISABLED_;
                }
            }
        }
    }
    NdrWriter w;
    w.u32(enabled);
    w.u32(state);
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcGetNumberOfMissedRuns(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path) || !r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    DWORD runs = 0;
    std::vector<std::string> parts;
    HRESULT hr = split_path("\\", path, &parts);
    if (hr == S_OK) {
        bool is_dir = false;
        std::string h = host_path(parts, &is_dir);
        if (parts.empty() || h.empty() || is_dir) hr = TS_HR_WIN32(2);
        else runs = (DWORD)load_state(join_path(parts)).missed;
    }
    NdrWriter w;
    w.u32(runs);
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

WINAPI void rpc_SchRpcEnableTask(RPC_MESSAGE_ *msg)
{
    NdrReader r(msg->Buffer, msg->BufferLength);
    std::string path;
    if (!r.wstring(&path)) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }
    uint32_t enabled = r.u32();
    if (!r.ok) { rpc_raise(ndr::RPC_X_BAD_STUB_DATA); return; }

    std::vector<std::string> parts;
    HRESULT hr = split_path("\\", path, &parts);
    if (hr == S_OK) {
        bool is_dir = false;
        std::string h = host_path(parts, &is_dir);
        if (parts.empty() || h.empty() || is_dir) hr = TS_HR_WIN32(2);
        else {
            std::string tp = join_path(parts);
            hr = may_change(tp);
            if (hr == S_OK) {
                Node *t = nullptr;
                hr = load_task(h, &t);
                if (hr == S_OK) {
                    set_text(t, "Settings/Enabled", enabled ? "true" : "false");
                    if (!save_task(h, t)) hr = TS_HR_WIN32(5);
                    else { update_armed(); request("reload", false); }
                    node_unref(t);
                }
            }
        }
    }
    NdrWriter w;
    w.u32((uint32_t)hr);
    rpc_send_reply(msg, w);
}

RPC_DISPATCH_FUNCTION_ atsvc_procs[] = {
    rpc_NetrJobAdd, rpc_NetrJobDel, rpc_NetrJobEnum, rpc_NetrJobGetInfo,
};
RPC_DISPATCH_TABLE_ atsvc_dispatch = { 4, atsvc_procs, 0 };
RPC_INTERFACE_ atsvc_ifspec = {
    sizeof(RPC_INTERFACE_),
    { { 0x1ff70682, 0x0a51, 0x30e8, { 0x07, 0x6d, 0x74, 0x0b, 0xe8, 0xce, 0xe9, 0x8b } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    &atsvc_dispatch, 0, nullptr, nullptr, nullptr, 0
};

RPC_DISPATCH_FUNCTION_ schrpc_procs[] = {
    rpc_SchRpcHighestVersion, rpc_SchRpcRegisterTask, rpc_SchRpcRetrieveTask, rpc_SchRpcCreateFolder,
    rpc_SchRpcSetSecurity, rpc_SchRpcGetSecurity, rpc_SchRpcEnumFolders, rpc_SchRpcEnumTasks,
    rpc_SchRpcEnumInstances, rpc_SchRpcGetInstanceInfo, rpc_SchRpcStopInstance, rpc_SchRpcStop,
    rpc_SchRpcRun, rpc_SchRpcDelete, rpc_SchRpcRename, rpc_SchRpcScheduledRuntimes,
    rpc_SchRpcGetLastRunInfo, rpc_SchRpcGetTaskInfo, rpc_SchRpcGetNumberOfMissedRuns, rpc_SchRpcEnableTask,
};
RPC_DISPATCH_TABLE_ schrpc_dispatch = { 20, schrpc_procs, 0 };
RPC_INTERFACE_ schrpc_ifspec = {
    sizeof(RPC_INTERFACE_),
    { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    &schrpc_dispatch, 0, nullptr, nullptr, nullptr, 0
};

void *g_rpc_bindings = nullptr;
bool g_rpc_started = false;

void sched_rpc_start()
{
    auto use_ep = (LONG (WINAPI *)(const char *, unsigned, const char *, void *))TT_CACHED_FN("rpcrt4", "RpcServerUseProtseqEpA");
    auto use_ps = (LONG (WINAPI *)(const char *, unsigned, void *))TT_CACHED_FN("rpcrt4", "RpcServerUseProtseqA");
    auto reg_if = (LONG (WINAPI *)(const RPC_INTERFACE_ *, const GUID *, void *))TT_CACHED_FN("rpcrt4", "RpcServerRegisterIf");
    auto inq_b  = (LONG (WINAPI *)(void **))TT_CACHED_FN("rpcrt4", "RpcServerInqBindings");
    auto ep_reg = (LONG (WINAPI *)(const RPC_INTERFACE_ *, void *, void *, const char *))TT_CACHED_FN("rpcrt4", "RpcEpRegisterA");
    auto listen_fn = (LONG (WINAPI *)(unsigned, unsigned, unsigned))TT_CACHED_FN("rpcrt4", "RpcServerListen");
    if (!use_ep || !reg_if || !inq_b || !ep_reg || !listen_fn) return;
    LONG st = use_ep("ncalrpc", 20, "schedsvc", nullptr);
    if (st && use_ps) st = use_ps("ncalrpc", 20, nullptr);
    if (st) return;
    if (reg_if(&atsvc_ifspec, nullptr, nullptr)) return;
    if (reg_if(&schrpc_ifspec, nullptr, nullptr)) return;
    if (inq_b(&g_rpc_bindings) == 0 && g_rpc_bindings) {
        ep_reg(&atsvc_ifspec, g_rpc_bindings, nullptr, "AT Service");
        ep_reg(&schrpc_ifspec, g_rpc_bindings, nullptr, "Task Scheduler Service");
    }
    listen_fn(1, 20, 1);
    g_rpc_started = true;
}

void sched_rpc_stop()
{
    if (!g_rpc_started) return;
    g_rpc_started = false;
    auto ep_unreg = (LONG (WINAPI *)(const RPC_INTERFACE_ *, void *, void *))TT_CACHED_FN("rpcrt4", "RpcEpUnregister");
    auto free_bv  = (LONG (WINAPI *)(void **))TT_CACHED_FN("rpcrt4", "RpcBindingVectorFree");
    auto unreg_if = (LONG (WINAPI *)(const RPC_INTERFACE_ *, const GUID *, unsigned))TT_CACHED_FN("rpcrt4", "RpcServerUnregisterIf");
    auto stop_fn  = (LONG (WINAPI *)(void *))TT_CACHED_FN("rpcrt4", "RpcMgmtStopServerListening");
    auto wait_fn  = (LONG (WINAPI *)(void))TT_CACHED_FN("rpcrt4", "RpcMgmtWaitServerListen");
    if (g_rpc_bindings) {
        if (ep_unreg) {
            ep_unreg(&atsvc_ifspec, g_rpc_bindings, nullptr);
            ep_unreg(&schrpc_ifspec, g_rpc_bindings, nullptr);
        }
        if (free_bv) free_bv(&g_rpc_bindings);
        g_rpc_bindings = nullptr;
    }
    if (stop_fn) stop_fn(nullptr);
    if (wait_fn) wait_fn();
    if (unreg_if) {
        unreg_if(&atsvc_ifspec, nullptr, 1);
        unreg_if(&schrpc_ifspec, nullptr, 1);
    }
}

int64_t sched_now()
{
    int64_t t = time(nullptr);
    if (tt_sched_test_hook("test-clock-back")) return t - 600;
    return t;
}
WINAPI void service_main(DWORD argc, WCHAR **argv)
{
    status_handle = ((void *(WINAPI *)(const WCHAR *, void *, void *))TT_CACHED_FN("advapi32", "RegisterServiceCtrlHandlerExW"))((const WCHAR *)u"Schedule", (void *)control, nullptr);
    sched_rpc_start();
    /* Publish RUNNING before listen() so StartServiceW("Schedule") (which returns as soon as engine_running() connects)
     * never beats SetServiceStatus(SERVICE_RUNNING) in QueryServiceStatusEx; re-write after listen() so dir_watch wakes
     * even if it polled between the first write and listen(). */
    int sfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    __atomic_store_n(&stop_ev_fd, sfd, __ATOMIC_RELEASE);
    set_status(4 /* RUNNING */, 0);
    if (listen(listen_fd, 16)) {
        close(listen_fd);
        listen_fd = -1;
        { sockaddr_un a; socklen_t l; if (engine_addr(&a, &l)) unlink(a.sun_path); }
        sched_rpc_stop();
        if (sfd >= 0) { __atomic_store_n(&stop_ev_fd, -1, __ATOMIC_RELEASE); close(sfd); }
        if (start_lock_fd >= 0) { close(start_lock_fd); start_lock_fd = -1; }
        set_status(1 /* STOPPED */, 0);
        return;
    }
    set_status(4 /* RUNNING */, 0);
    if (start_lock_fd >= 0) { close(start_lock_fd); start_lock_fd = -1; }
    bool logon = false;
    for (DWORD i = 1; i < argc; i++) if (u8(argv[i]) == "logon") logon = true;
    /* records of an earlier instance: those runs are over */
    std::string rd = state_dir("run");
    std::vector<std::string> stale;
    list_dir(rd, nullptr, &stale);
    for (auto &f : stale) unlink((rd + "/" + f).c_str());
    last_tick = sched_now();
    reload(last_tick);
    if (logon) {
        if (first_since("booted", boot_id())) add_event_triggers(TT_BOOT, "");
        if (first_logon()) add_event_triggers(TT_LOGON, "");
    }
    int idle = 0;
    int64_t last_check = mono_ms();
    const int look = tt_session_look_ms();
    while (!stop_requested.load(std::memory_order_acquire)) {
        int64_t now = sched_now(), mono = mono_s(), now_m = mono_ms();
        if (last_tick > now && last_tick - now > 1) { reload(now); last_tick = now; }
        /* sleep on descriptors (listen_fd, stop_ev_fd, running task pidfds) until next trigger, limit, or session look */
        const int64_t interval = idle ? look : 2 * look;
        int64_t wait_ms = std::max<int64_t>(0, last_check + interval - now_m);
        for (Watch &w : watched) for (int64_t x : w.next) if (x < TS_NEVER) {
            int64_t d = x > now ? x - now : 0;
            if (d <= wait_ms / 1000) wait_ms = std::min(wait_ms, d * 1000);
        }
        for (Pending &p : pending) {
            int64_t d = p.due > mono ? p.due - mono : 0;
            if (d <= wait_ms / 1000) wait_ms = std::min(wait_ms, d * 1000);
        }
        std::vector<pollfd> pfds;
        pfds.reserve(2 + running.size());
        pfds.push_back({ listen_fd, POLLIN, 0 });
        if (sfd >= 0) pfds.push_back({ sfd, POLLIN, 0 });
        for (Inst *in : running) {
            if (!in->stopping && in->limit > 0) {
                int64_t limit_ms = in->limit > INT64_MAX / 1000 ? INT64_MAX : in->limit * 1000;
                int64_t elapsed = now_m > in->mono_start ? now_m - in->mono_start : 0;
                int64_t rem = elapsed >= limit_ms ? 0 : limit_ms - elapsed;
                wait_ms = std::min(wait_ms, rem);
            }
            if (in->pidfd >= 0) pfds.push_back({ in->pidfd, POLLIN, 0 });
            else if (in->async_act && in->async_act->done_fd >= 0) pfds.push_back({ in->async_act->done_fd, POLLIN, 0 });
            else if (in->proc || in->async_act) wait_ms = std::min<int64_t>(wait_ms, 100);   /* fallback only if pidfd_open/eventfd failed */
        }
        int pr = tt_poll_eintr(pfds.data(), (nfds_t)pfds.size(), (int)std::min<int64_t>(wait_ms, INT_MAX));
        if (pr > 0) {
            if (sfd >= 0 && (pfds[1].revents & POLLIN)) { uint64_t v; (void)tt_read_some_fd(sfd, &v, sizeof v); }
            if (pfds[0].revents & POLLIN) {
                int c;
                do { c = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC); } while (c < 0 && errno == EINTR);
                if (c >= 0) { serve(c); close(c); }
                else if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(100000);   /* out of fds: the socket stays readable, no spin */
            }
        }
        now = sched_now();
        if (last_tick > now && last_tick - now > 1) reload(now);
        reap();
        fire_due(now);
        last_tick = now;
        const int64_t check_m = mono_ms();
        if (check_m - last_check >= interval) {
            last_check = check_m;
            idle = session_alive() || !running.empty() || !pending.empty() || !queued.empty() ? 0 : idle + 1;
            if (idle >= 3) break;   /* the session is over */
        }
    }
    for (Inst *i : running) terminate(i, SCHED_S_TASK_TERMINATED);
    while (!running.empty()) finish(running.back());
    close(listen_fd);
    listen_fd = -1;
    { sockaddr_un a; socklen_t l; if (engine_addr(&a, &l)) unlink(a.sun_path); }   /* (still ours: the engine lock is held until exit) */
    for (int i = 0; i < 1000 && tt_sched_test_hook("test-late-end"); i++) usleep(10000);   /* (until the test removes it) */
    sched_rpc_stop();
    TT_TRACE("Schedule: stopped\n");
    set_status(1 /* STOPPED */, 0);
}
bool autostart_off(void)
{
    const char *e = getenv("TITANIA_NO_AUTOSTART_SERVICES");
    return !tt_prefix || (e && *e && strcmp(e, "0"));
}
} // namespace

/* the auto-start services of this host boot are still to be started; from now on they are not */
bool tt_boot_services_due(bool any)
{
    if (autostart_off()) return false;
    if (!any) first_since("autostart-booted", boot_id());
    return any;
}

/* svchost.exe (builtin program): the service host of the standard services Titania runs as processes, started by
 * tt_service_demand_start (services.cpp): a top-level runtime process, its start lock at TITANIA_SERVICE_LOCKFD */
int tt_svchost_main(void)
{
    int start_lock = -1;
    if (const char *v = getenv("TITANIA_SERVICE_LOCKFD")) { start_lock = atoi(v); if (start_lock < 3 || fcntl(start_lock, F_SETFD, FD_CLOEXEC)) start_lock = -1; }
    extern void tt_unix_env_unset(const char *name);
    tt_unix_env_unset("TITANIA_SERVICE_LOCKFD"); tt_env_set("TITANIA_SERVICE_LOCKFD", nullptr);
    std::string svc;
    for (int i = 1; i + 1 < tt_argc; i++) if (!strcasecmp(tt_argv[i], "-s")) svc = tt_argv[i + 1];
    /* a shared host of the standard services, one per svchost group (services.cpp shared_host_pid): its start lock is
     * its group's lock, fd 4 all hosts' (shared), both held while it lives, by none of its children; it ends when the
     * session does */
    if (svc.empty() && tt_service_name && start_lock >= 0) {
        fcntl(4, F_SETFD, FD_CLOEXEC);
        extern void tt_kuser_stop(void); tt_kuser_stop();   /* kuser.cpp: no program here, no clock to keep */
        int nul;
        do { nul = open("/dev/null", O_RDWR | O_CLOEXEC); } while (nul < 0 && errno == EINTR);
        if (nul >= 0 && !getenv("TITANIA_SCHED_STDERR")) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
        if (nul > 2) close(nul);
        /* the boot's auto-start services (services.cpp), once per host boot as Windows' SCM (not at every session: a
         * service the user stopped or that stopped itself, an updater, stays stopped), as soon as a program runs (not
         * for a service's status query alone); DelayedAutoStart ones 120 s into a session, once per boot as well */
        bool off = autostart_off() || strcmp(tt_service_name, "netsvcs"), booted = off, delayed = off;
        /* asked by the program that started it (tt_boot_services_due), which may have ended by now. Bug: it left them to a
         * later program, or to none. A host that a service started looks for a program itself */
        bool asked = getenv("TITANIA_BOOT_SERVICES");
        tt_unix_env_unset("TITANIA_BOOT_SERVICES"); tt_env_set("TITANIA_BOOT_SERVICES", nullptr);
        if (tt_sched_test_hook("test-late-host")) sleep(1);
        const unsigned look = tt_session_look_ms();
        for (int idle = 0, up = 0;; up++) {
            bool alive = session_alive();
            if (!booted && (asked || program_runs())) { booted = true; if (first_since("autostart-booted", boot_id())) tt_services_autostart(false); }
            if (alive && !delayed && up >= 120) { delayed = true; if (first_since("autostart-delayed", boot_id())) tt_services_autostart(true); }
            idle = alive ? 0 : idle + 1;
            if (idle >= 3) break;   /* the session is over (no further second holding the locks) */
            usleep(look * 1000);
        }
        return 0;
    }
    /* only as started by tt_service_demand_start: the service name, -s Schedule and its start lock */
    if (strcasecmp(svc.c_str(), "Schedule") || !tt_service_name || start_lock < 0) return 1;
    extern void tt_kuser_stop(void); tt_kuser_stop();   /* kuser.cpp: Schedule runs no guest PE code, no 1 kHz clock needed */
    tt_token_elevate_process();   /* M2: the service's own token, whoever started it */
    /* one scheduler per prefix: the engine lock, then the socket (a crashed scheduler's file is replaced) */
    int lk;
    do { lk = open(engine_lock_path().c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600); } while (lk < 0 && errno == EINTR);
    if (lk < 0) return 1;
    struct stat lk_st{};
    if (fstat(lk, &lk_st) != 0 || !S_ISREG(lk_st.st_mode)) { close(lk); return 1; }
    /* (again for 2 s: tt_sched_process_there holds it for a moment, an earlier scheduler until it has ended; bug: no start) */
    for (int64_t end = mono_ms() + 2000; tt_flock_eintr_blocked(lk, LOCK_EX | LOCK_NB);) {
        if (errno != EWOULDBLOCK || mono_ms() >= end) { close(lk); return 1; }
        usleep(2000);
    }
    sockaddr_un a; socklen_t l;
    if (!engine_addr(&a, &l)) { tt_log("Schedule: no private runtime directory: the Task Scheduler cannot run\n"); return 1; }
    unlink(a.sun_path);
    listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    mode_t um = umask(077);
    bool bound = listen_fd >= 0 && !bind(listen_fd, (sockaddr *)&a, l);
    umask(um);
    if (!bound) {   /* (listen: service_main, once its RPC endpoints are registered) */
        if (listen_fd >= 0) { close(listen_fd); listen_fd = -1; }
        return 1;
    }
    start_lock_fd = start_lock;   /* closed in service_main once RPC endpoints + listen_fd are serving */
    /* a service has no console: its tasks do not write into the terminal of whoever started it */
    int nul;
    do { nul = open("/dev/null", O_RDWR | O_CLOEXEC); } while (nul < 0 && errno == EINTR);
    if (nul >= 0 && !getenv("TITANIA_SCHED_STDERR")) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
    if (nul > 2) close(nul);
    struct { const WCHAR *name; void *proc; } table[2] = { { (const WCHAR *)u"Schedule", (void *)service_main }, { nullptr, nullptr } };
    BOOL ok = ((BOOL (WINAPI *)(void *))TT_CACHED_FN("advapi32", "StartServiceCtrlDispatcherW"))(table);
    int old_sfd = __atomic_exchange_n(&stop_ev_fd, -1, __ATOMIC_ACQ_REL);
    if (old_sfd >= 0) close(old_sfd);
    if (start_lock_fd >= 0) { close(start_lock_fd); start_lock_fd = -1; }
    return ok ? 0 : 1;
}

/* Lightweight single-threaded svchost.exe group host launcher (PERF-4): invoked from main() before
 * PE/registry/PEB/thread init, forks all passive svchost groups from one process (fd 3 = ready pipe,
 * fd 4 = svchost.lock shared, fds 5..5+k-1 = per-group svchost-<g>.lock exclusive). */
int tt_svchost_light_main(void)
{
    const char *raw = getenv("TITANIA_SVCHOST_LIGHT");
    std::string spec = raw ? raw : "";
    { extern void tt_unix_env_unset(const char *name); tt_unix_env_unset("TITANIA_SVCHOST_LIGHT"); }
    const char *pfx = getenv("TITANIA_PREFIX");
    if (spec.empty() || !pfx || !*pfx) return 1;
    struct stat st3 = {}, st4 = {};
    if (fstat(3, &st3) || !S_ISFIFO(st3.st_mode) || fstat(4, &st4) || !S_ISREG(st4.st_mode)) return 1;
    std::vector<int32_t> groups;
    for (const char *p = spec.c_str(); *p;) {
        char *e = nullptr;
        long g = strtol(p, &e, 10);
        if (e == p || g < 0 || g > 64 || groups.size() >= 16) return 1;
        groups.push_back((int32_t)g);
        p = (*e == ',') ? e + 1 : e;
    }
    if (groups.empty()) return 1;
    for (size_t i = 0; i < groups.size(); i++) {
        struct stat stl = {};
        if (fstat(5 + (int)i, &stl) || !S_ISREG(stl.st_mode)) return 1;
    }
    char *rp = realpath(pfx, nullptr);
    if (!rp) return 1;
    tt_prefix = rp;
    tt_session0 = true;
    extern const char *tt_prefix_run_dir(void);
    (void)tt_prefix_run_dir();   /* warm cached runtime dir once before fork */
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    fcntl(3, F_SETFD, FD_CLOEXEC);
    fcntl(4, F_SETFD, FD_CLOEXEC);
    for (size_t i = 0; i < groups.size(); i++) fcntl(5 + (int)i, F_SETFD, FD_CLOEXEC);
    /* One read-only 4 KiB placeholder PEB page shared across all forked passive hosts so proclist
     * caches them in members[] and NtQueryInformationProcess(PBI) returns a valid readable PEB. */
    void *light_peb = mmap(nullptr, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const uint64_t peb_addr = light_peb != MAP_FAILED ? (uint64_t)(uintptr_t)light_peb : 0;
    const uint32_t wow64 = TT_64 ? 1u : 2u;

    auto run_idle_loop = []() {
        prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
        extern void tt_hbroker_start(void);
        extern void tt_hbroker_ready(void);
        extern void tt_hbroker_stop(void);
        extern void tt_proclist_publish(void);
        extern void tt_proclist_handles_ready(void);
        tt_hbroker_start();
        tt_hbroker_ready();
        tt_proclist_publish();
        tt_proclist_handles_ready();
        const unsigned look = tt_session_look_ms();
        for (int idle = 0;;) {
            bool alive = tt_services_session_alive();
            idle = alive ? 0 : idle + 1;
            if (idle >= 3) break;
            usleep(look * 1000);
        }
        tt_hbroker_stop();
    };

    struct light_rec { int32_t group; int32_t pid; uint64_t peb; uint32_t wow64; uint32_t pad; };
    std::vector<light_rec> recs;
    recs.reserve(groups.size());
    recs.push_back({ groups[0], (int32_t)getpid(), peb_addr, wow64, 0 });
    for (size_t i = 1; i < groups.size(); i++) {
        pid_t c = fork();
        if (c == 0) {
            setsid();
            close(3);
            for (size_t j = 0; j < groups.size(); j++) if (j != i) close(5 + (int)j);
            run_idle_loop();
            _exit(0);
        }
        if (c > 0) recs.push_back({ groups[i], (int32_t)c, peb_addr, wow64, 0 });
    }
    for (size_t j = 1; j < groups.size(); j++) close(5 + (int)j);
    (void)tt_write_all_fd(3, recs.data(), recs.size() * sizeof(light_rec));
    close(3);
    run_idle_loop();
    return 0;
}

/* Process start (src/process.cpp, on the main thread before the entry point): a session begins when the scheduler has
 * tasks to watch and is not running. M1: no thread of the program's (no DLL_THREAD_ATTACH, nothing to enumerate):
 * the scheduler is started as a process of its own, fire and forget (tt_service_demand_start). Its cost while the
 * scheduler runs: an access() and an open() + flock() + close() of the engine lock. */
void tt_sched_process_start(void)
{
    if (tt_service_name || !tt_prefix) return;
    std::string b = std::string(tt_prefix) + "/tasksched/armed";
    if (access(b.c_str(), F_OK)) return;
    if (tt_sched_process_there()) return;
    tt_service_demand_start("Schedule", { "logon" }, engine_running, false);
}

/* ================================================================== schtasks.exe */
namespace {
std::string out_buf;
bool want_hresult;   /* /HRESULT: the exit code is the HRESULT of a failure (M7) */
constexpr HRESULT E_INVALIDARG_ = (HRESULT)0x80070057;
void say(const std::string &s) { out_buf += s; }
void flush_out(int fd = 1)
{
    std::string o;
    for (char c : out_buf) { if (c == '\n') o += '\r'; o += c; }
    write_all(fd, o);
    out_buf.clear();
}
int fail(const std::string &msg, HRESULT hr = E_INVALIDARG_)
{
    flush_out(); out_buf = "ERROR: " + msg + "\n"; flush_out(2);
    return want_hresult ? (int)hr : 1;
}
std::string hr_text(HRESULT hr)
{
    switch ((DWORD)hr) {
    case 0x80070002: return "The system cannot find the file specified.";
    case 0x80070003: return "The system cannot find the path specified.";
    case 0x80070005: return "Access is denied.";
    case 0x800700B7: return "Cannot create a file when that file already exists.";
    case 0x8007052E: return "The user name or password is incorrect.";
    case 0x8004131F: return "An instance of this task is already running.";
    case 0x80041320: return "The task will not run because the user is not logged on.";
    case 0x80041326: return "The task is disabled.";
    case 0x80041328: return "The task cannot be started on demand.";
    case 0x8004131A: return "The task XML is malformed.";
    case 0x80041316: return "The task XML contains an unexpected node.";
    case 0x80041317: return "The task XML contains an element or attribute from an unexpected namespace.";
    case 0x80041318: return "The task XML contains a value which is incorrectly formatted or out of range.";
    case 0x80041319: return "The task XML is missing a required element or attribute.";
    }
    char b[64]; snprintf(b, sizeof b, "0x%08X", (unsigned)hr);
    return b;
}
int fail_hr(HRESULT hr) { return fail(hr_text(hr), hr); }
std::string task_name(const std::string &tn) { return tn.empty() || tn[0] == '\\' ? tn : "\\" + tn; }
std::string upper(std::string s) { for (char &c : s) c = (char)toupper((unsigned char)c); return s; }
/* "HH:mm" or "HH:mm:ss" */
bool parse_hm(const std::string &s, int *h, int *m)
{
    int sec = 0, n = 0;
    if (s.size() == 5 ? sscanf(s.c_str(), "%2d:%2d%n", h, m, &n) != 2 || n != 5
                      : s.size() != 8 || sscanf(s.c_str(), "%2d:%2d:%2d%n", h, m, &sec, &n) != 3 || n != 8) return false;
    for (char c : s) if (!isdigit((unsigned char)c) && c != ':') return false;
    return *h >= 0 && *h < 24 && *m >= 0 && *m < 60 && sec >= 0 && sec < 60;
}
/* "mm/dd/yyyy", a day the month has */
bool parse_mdy(const std::string &s, int *Y, int *M, int *D)
{
    int n = 0;
    if (sscanf(s.c_str(), "%2d/%2d/%4d%n", M, D, Y, &n) != 3 || n != (int)s.size()) return false;
    for (char c : s) if (!isdigit((unsigned char)c) && c != '/') return false;
    return *Y >= 1601 && *M >= 1 && *M <= 12 && *D >= 1 && *D <= days_in_month(*Y, *M);
}
/* /TR as Windows splits it (M7: /change wrote it all into Command): the program up to the first blank outside quotes
 * (quotes kept, as schtasks stores them), the rest its arguments */
void split_tr(const std::string &tr, std::string *cmd, std::string *args)
{
    size_t i = 0;
    while (i < tr.size() && tr[i] == ' ') i++;
    size_t b = i;
    bool q = false;
    while (i < tr.size() && (q || tr[i] != ' ')) { if (tr[i] == '"') q = !q; i++; }
    *cmd = tr.substr(b, i - b);
    while (i < tr.size() && tr[i] == ' ') i++;
    *args = tr.substr(i);
}
const char *const DAY3[] = { "SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT" };
const char *const DAYS[] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
const char *const MON3[] = { "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC" };
const char *const MONTHS[] = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
/* a list "MON,WED" / "*" of names: their bits, -1 when a name is unknown */
int name_mask(const std::string &list, const char *const *names, int n)
{
    std::string l = upper(list);
    if (l == "*") return (1 << n) - 1;
    int mask = 0;
    for (size_t i = 0; i <= l.size();) {
        size_t e = l.find(',', i);
        if (e == std::string::npos) e = l.size();
        std::string w = l.substr(i, e - i);
        int k = -1;
        for (int j = 0; j < n; j++) if (w == names[j]) k = j;
        if (k < 0) return -1;
        mask |= 1 << k;
        i = e + 1;
    }
    return mask;
}

/* /SC ... as a trigger of task t */
bool make_trigger(Node *t, std::map<std::string, std::string> &o, std::string *err)
{
    std::string s = upper(o["/sc"]), mo = upper(o["/mo"]), days = o["/d"];
    time_t now = time(nullptr);
    struct tm tm; localtime_r(&now, &tm);
    int h = tm.tm_hour, m = tm.tm_min;
    if (o.count("/st") && !parse_hm(o["/st"], &h, &m)) { *err = "Invalid starttime value."; return false; }
    int Y = tm.tm_year + 1900, M = tm.tm_mon + 1, D = tm.tm_mday;
    if (o.count("/sd") && !parse_mdy(o["/sd"], &Y, &M, &D)) { *err = "Invalid Start Date (Date should be in \"mm/dd/yyyy\" format)."; return false; }
    char start[40]; snprintf(start, sizeof start, "%04d-%02d-%02dT%02d:%02d:00", Y, M, D, h, m);
    /* /MO: its range per schedule (M7) */
    int every = 1;
    bool numeric = !mo.empty() && mo.find_first_not_of("0123456789") == std::string::npos && mo.size() < 6;
    int lo = 1, hi = 0;
    if (s == "MINUTE") hi = 1439; else if (s == "HOURLY") hi = 23; else if (s == "DAILY") hi = 365; else if (s == "WEEKLY") hi = 52;
    else if (s == "MONTHLY") hi = 12;
    if (!mo.empty() && s != "MONTHLY") {
        if (!hi) { *err = "Invalid syntax. /MO is not allowed for this schedule type."; return false; }
        if (!numeric || atoi(mo.c_str()) < lo || atoi(mo.c_str()) > hi) { *err = "Invalid value for /MO option."; return false; }
    }
    if (numeric) every = atoi(mo.c_str());
    Node *tr = find(t, "Triggers", true), *n;
    if (s == "ONCE" || s == "MINUTE" || s == "HOURLY") {
        n = node_new("TimeTrigger");
        if (s != "ONCE") {
            set_text(n, "Repetition/Interval", s == "MINUTE" ? "PT" + std::to_string(every) + "M" : "PT" + std::to_string(every) + "H");
            set_text(n, "Repetition/StopAtDurationEnd", "false");
        }
    } else if (s == "DAILY") { n = node_new("CalendarTrigger"); set_text(n, "ScheduleByDay/DaysInterval", std::to_string(every)); }
    else if (s == "WEEKLY") {
        int mask = days.empty() ? 1 << tm.tm_wday : name_mask(days, DAY3, 7);
        if (mask <= 0) { *err = "Invalid value for /D option."; return false; }
        n = node_new("CalendarTrigger");
        Node *dw = find(n, "ScheduleByWeek/DaysOfWeek", true);
        for (int i = 0; i < 7; i++) if (mask & (1 << i)) find(dw, DAYS[i], true);
        set_text(n, "ScheduleByWeek/WeeksInterval", std::to_string(every));
    } else if (s == "MONTHLY") {   /* M5: /MO 1-12 with /D 1-31, /MO FIRST..LAST with /D MON..SUN, /MO LASTDAY; /M months */
        static const char *const weeks[] = { "FIRST", "SECOND", "THIRD", "FOURTH", "LAST" };
        int wk = -1;
        for (int i = 0; i < 5; i++) if (mo == weeks[i]) wk = i;
        if (!mo.empty() && !numeric && wk < 0 && mo != "LASTDAY") { *err = "Invalid value for /MO option."; return false; }
        if (numeric && (every < 1 || every > 12)) { *err = "Invalid value for /MO option."; return false; }
        int months = 0;
        if (o.count("/m")) {
            if (numeric && every > 1) { *err = "Invalid syntax. /M is not allowed with a numeric /MO."; return false; }
            if ((months = name_mask(o["/m"], MON3, 12)) <= 0) { *err = "Invalid value for /M option."; return false; }
        } else if (numeric || mo.empty()) for (int k = M - 1; k < M - 1 + 12; k += every) months |= 1 << (k % 12);
        else months = 0xFFF;
        n = node_new("CalendarTrigger");
        if (wk >= 0) {
            int dmask = days.empty() ? -1 : name_mask(days, DAY3, 7);
            if (dmask <= 0 || (dmask & (dmask - 1))) { node_unref(n); *err = "Invalid value for /D option."; return false; }
            Node *b = find(n, "ScheduleByMonthDayOfWeek", true);
            set_text(b, "Weeks/Week", wk == 4 ? "Last" : std::to_string(wk + 1));
            for (int i = 0; i < 7; i++) if (dmask & (1 << i)) find(b, std::string("DaysOfWeek/") + DAYS[i], true);
        } else {
            int day = 1;
            if (mo == "LASTDAY") { if (!days.empty()) { node_unref(n); *err = "Invalid syntax. /D is not allowed with /MO LASTDAY."; return false; } }
            else if (!days.empty()) {
                day = days.find_first_not_of("0123456789") == std::string::npos && days.size() < 3 ? atoi(days.c_str()) : 0;
                if (day < 1 || day > 31) { node_unref(n); *err = "Invalid value for /D option."; return false; }
            }
            set_text(n, "ScheduleByMonth/DaysOfMonth/Day", mo == "LASTDAY" ? "Last" : std::to_string(day));
        }
        Node *ms = find(n, std::string(wk >= 0 ? "ScheduleByMonthDayOfWeek" : "ScheduleByMonth") + "/Months", true);
        for (int i = 0; i < 12; i++) if (months & (1 << i)) find(ms, MONTHS[i], true);
    } else if (s == "ONLOGON") n = node_new("LogonTrigger");
    else if (s == "ONSTART") n = node_new("BootTrigger");
    else if (s == "ONIDLE") n = node_new("IdleTrigger");
    else { *err = "Invalid value for /SC option."; return false; }
    if (!n || !tr) { node_unref(n); *err = "Out of memory."; return false; }
    if (n->name == "TimeTrigger" || n->name == "CalendarTrigger") set_text(n, "StartBoundary", start);
    if (o.count("/ed")) {
        if (!parse_mdy(o["/ed"], &Y, &M, &D)) { node_unref(n); *err = "Invalid End Date (Date should be in \"mm/dd/yyyy\" format)."; return false; }
        char end[40]; snprintf(end, sizeof end, "%04d-%02d-%02dT23:59:59", Y, M, D);
        set_text(n, "EndBoundary", end);
    }
    set_text(n, "Enabled", "true");
    insert(tr, n);
    return true;
}

/* M7: a question on the console (Y/N); false for no and when there is no answer (stdin at its end: not interactive) */
bool confirm(const std::string &q)
{
    say(q); flush_out();
    std::string line; char c;
    for (;;) {
        ssize_t r = read(0, &c, 1);
        if (r < 0 && errno == EINTR) continue;
        if (r != 1 || c == '\n') break;
        line += c;
    }
    while (!line.empty() && isspace((unsigned char)line.back())) line.pop_back();
    say("\n");
    return !strcasecmp(line.c_str(), "y") || !strcasecmp(line.c_str(), "yes");
}

int sch_create(std::map<std::string, std::string> &o)
{
    struct WipeRp { std::map<std::string, std::string> &m; ~WipeRp() { if (auto it = m.find("/rp"); it != m.end()) tt_wipe(it->second); } } wipe_rp{ o };
    std::string tn = task_name(o["/tn"]);
    if (tn.empty()) return fail("Invalid syntax. Mandatory option '/tn' is missing.");
    std::string ru = o.count("/ru") ? o["/ru"] : "";
    std::string svc_sid = canonical_service_account(ru);
    std::string grp_sid;
    bool is_svc = !svc_sid.empty() || service_account(ru);
    bool is_grp = !is_svc && resolve_group_sid(ru, &grp_sid);
    std::string user = is_grp ? "" : !svc_sid.empty() ? svc_sid : ru;
    Node *t = nullptr;
    if (o.count("/xml")) {
        char *u = tt_win_to_unix(o["/xml"].c_str());
        if (!u) return fail("The system cannot find the file specified.", TS_HR_WIN32(2));
        std::vector<uint8_t> b;
        bool rd_ok = tt_read_regular_file(u, b, SIZE_MAX, false);
        int rerr = errno;
        free(u);
        if (!rd_ok) {
            if (rerr == ENOENT || rerr == ENOTDIR) return fail("The system cannot find the file specified.", TS_HR_WIN32(2));
            if (rerr == ENOMEM) return fail("Out of memory.", E_OUTOFMEMORY);
            return fail_hr(SCHED_E_MALFORMEDXML);
        }
        std::string xml;
        if (!utf16_file_to_utf8(b, &xml)) return fail("Out of memory.", E_OUTOFMEMORY);
        if (HRESULT hr = parse_task(xml, &t)) return fail_hr(hr);
        if (is_grp) {
            Node *pr = find(t, "Principals/Principal", true);
            if (!attr(pr, "id")) set_attr(pr, "id", "Author");
            remove(pr, "UserId");
            remove(pr, "LogonType");
            set_text(pr, "GroupId", grp_sid);
        }
    } else {
        if (!o.count("/tr")) { fail("Invalid syntax. Mandatory option '/tr' is missing."); return (int)0x80004005u /* E_FAIL */; }
        if (!o.count("/sc")) { fail("Invalid syntax. Mandatory option '/sc' is missing."); return (int)0x80004005u /* E_FAIL */; }
        t = node_new("Task");
        if (!t) return fail("Out of memory.", E_OUTOFMEMORY);
        set_attr(t, "version", "1.2"); set_attr(t, "xmlns", TASK_NS);
        set_text(t, "RegistrationInfo/Author", std::string(tt_user_name()));
        std::string err;
        if (!make_trigger(t, o, &err)) { node_unref(t); return fail(err); }
        std::string cmd, args;
        split_tr(o["/tr"], &cmd, &args);
        if (cmd.empty() || cmd.size() > 261) { node_unref(t); return fail("Invalid value for /TR option."); }
        Node *ex = find(t, "Actions/Exec", true);
        set_attr(find(t, "Actions"), "Context", "Author");
        set_text(ex, "Command", cmd);
        if (!args.empty()) set_text(ex, "Arguments", args);
        Node *pr = find(t, "Principals/Principal", true);
        set_attr(pr, "id", "Author");
        /* Win11 26100 Q150b: groups store GroupId without LogonType; service accounts store no LogonType;
         * /rp + /it stores InteractiveTokenOrPassword; /rp alone stores Password; omitted /ru stores caller UserId */
        if (is_grp) {
            set_text(pr, "GroupId", grp_sid);
        } else if (!is_svc) {
            if (user.empty()) user = tt_user_name();
            set_text(pr, "LogonType", o.count("/np") ? "S4U"
                                    : o.count("/rp") && o.count("/it") ? "InteractiveTokenOrPassword"
                                    : o.count("/rp") ? "Password"
                                    : "InteractiveToken");
        }
        std::string rl = upper(o["/rl"]);
        if (!rl.empty() && rl != "LIMITED" && rl != "HIGHEST") { node_unref(t); return fail("Invalid value for /RL option."); }
        if (rl == "HIGHEST") set_text(pr, "RunLevel", "HighestAvailable");
        if (o.count("/z")) set_text(t, "Settings/DeleteExpiredTaskAfter", "PT0S");
        if (HRESULT hr = check_task(t)) { node_unref(t); return fail_hr(hr); }
    }
    bool check_rp = o.count("/rp") != 0 && !is_svc && !is_grp;
    std::string rp = check_rp ? o["/rp"] : "";
    tt_wipe_on_exit<std::string> wipe_rp_local{ rp };
    int logon = check_rp ? (o.count("/it") ? 6 : 1) : 0;
    LONG flags = 2 | (o.count("/f") ? 4 : 0);
    HRESULT hr = register_task("\\", tn, t, flags, user, logon, "", nullptr, check_rp, check_rp, rp);
    if (hr == TS_HR_WIN32(183) && !o.count("/f")) {   /* Windows asks */
        if (!confirm("WARNING: The task name \"" + tn.substr(1) + "\" already exists. Do you want to replace it (Y/N)? ")) {
            node_unref(t);
            return fail("Cannot create a file when that file already exists.", hr);
        }
        hr = register_task("\\", tn, t, 6, user, logon, "", nullptr, check_rp, check_rp, rp);
    }
    node_unref(t);
    if (hr) return fail_hr(hr);
    say("SUCCESS: The scheduled task \"" + tn.substr(1) + "\" has successfully been created.\n");
    flush_out();
    return 0;
}

std::string status_of(const std::string &path, Node *t)
{
    bool on = true;
    if (Node *e = find(t, "Settings/Enabled")) parse_bool(e->text, &on);
    if (!on) return "Disabled";
    return instances(path).empty() ? "Ready" : "Running";
}
std::string next_run(Node *t)
{
    if (!setting(t, "Enabled", true)) return "N/A";   /* Win11 26100 RUN16 AN: disabled task shows N/A; disabled trigger shows date */
    const int64_t last = wall_time(30828, 1, 1, 0, 0, 0) - 1;
    int64_t best = TS_NEVER, now = time(nullptr);
    if (Node *tr = find(t, "Triggers"))
        for (Node *k : tr->kids)
            if (int y = trigger_type(k); y >= TT_TIME && y <= TT_MONTHLYDOW) best = std::min(best, next_fire(k, now, false, true));
    struct tm tm;
    if (best == TS_NEVER || best > last || !tt_localtime64(best, &tm)) return "N/A";
    char b[40]; strftime(b, sizeof b, "%m/%d/%Y %I:%M:%S %p", &tm);
    return b;
}
int sch_query(std::map<std::string, std::string> &o)
{
    bool xml = o.count("/xml") != 0;
    std::vector<std::pair<std::string, Node *>> list;
    if (o.count("/tn")) {
        std::string tn = task_name(o["/tn"]);
        std::vector<std::string> p;
        if (split_path("\\", tn, &p)) return fail("The filename, directory name, or volume label syntax is incorrect.", TS_HR_WIN32(123));
        bool dir; std::string h = host_path(p, &dir);
        Node *t;
        if (h.empty() || dir || load_task(h, &t)) return fail("The system cannot find the file specified.", TS_HR_WIN32(2));
        list.emplace_back(join_path(p), t);
    } else all_tasks(&list);
    if (xml) {
        if (list.size() > 1) say("<Tasks>\n");
        for (auto &t : list) {
            std::string x = write_xml(t.second, list.size() == 1);
            if (list.size() > 1) say("<!-- " + t.first + " -->\n");
            for (size_t i = 0; i < x.size(); i++) if (x[i] != '\r') out_buf += x[i];
        }
        if (list.size() > 1) say("</Tasks>\n");
    } else {
        std::string folder = "\x01";
        for (auto &t : list) {
            size_t s = t.first.rfind('\\');
            std::string f = s ? t.first.substr(0, s) : "\\", n = t.first.substr(s + 1);
            if (f != folder) {
                folder = f;
                say("\nFolder: " + f + "\nTaskName                                 Next Run Time          Status\n"
                    "======================================== ====================== ===============\n");
            }
            char line[256];
            snprintf(line, sizeof line, "%-40.40s %-22.22s %s\n", n.c_str(), next_run(t.second).c_str(), status_of(t.first, t.second).c_str());
            say(line);
        }
    }
    for (auto &t : list) node_unref(t.second);
    flush_out();
    return 0;
}
int sch_simple(const std::string &verb, std::map<std::string, std::string> &o)
{
    std::string tn = task_name(o["/tn"]);
    if (tn.empty()) return fail("Invalid syntax. Mandatory option '/tn' is missing.");
    std::vector<std::string> p;
    if (split_path("\\", tn, &p)) return fail("The filename, directory name, or volume label syntax is incorrect.", TS_HR_WIN32(123));
    bool dir; std::string h = host_path(p, &dir);
    if (h.empty() || dir) return fail("The system cannot find the file specified.", TS_HR_WIN32(2));
    std::string path = join_path(p), name = path.substr(1);
    if (verb == "/delete") {
        if (!o.count("/f") && !confirm("WARNING: Are you sure you want to remove the task \"" + name + "\" (Y/N)? "))
            return fail("The task was not deleted.", TS_HR_WIN32(1223));   /* (ERROR_CANCELLED) */
        if (HRESULT hr = delete_task("\\", path)) return fail_hr(hr);
        say("SUCCESS: The scheduled task \"" + name + "\" was successfully deleted.\n");
    } else if (verb == "/run") {
        if (HRESULT hr = run_task(path, o.count("/i") ? 2 : 0, {}, nullptr)) return fail_hr(hr);
        say("SUCCESS: Attempted to run the scheduled task \"" + name + "\".\n");
    } else if (verb == "/end") {
        if (HRESULT hr = may_change(path)) return fail_hr(hr);   /* R1: before "not running", as Windows' open fails */
        if (instances(path).empty()) return fail("The task is not running.", SCHED_E_TASK_NOT_RUNNING);
        if (HRESULT hr = stop_task(path)) return fail_hr(hr);
        say("SUCCESS: The scheduled task \"" + name + "\" has been terminated successfully.\n");
    } else {   /* /change: through register_task, with its checks (H2: /RL HIGHEST, a task an administrator registered) */
        std::string rl = o.count("/rl") ? upper(o["/rl"]) : "";
        if (o.count("/rl") && rl != "LIMITED" && rl != "HIGHEST") return fail("Invalid value for /RL option.");
        if (o.count("/enable") && o.count("/disable")) return fail("Invalid syntax. /ENABLE and /DISABLE cannot be used together.");
        Node *t;
        if (HRESULT hr = load_task(h, &t)) return fail_hr(hr);
        if (o.count("/enable")) set_text(t, "Settings/Enabled", "true");
        if (o.count("/disable")) set_text(t, "Settings/Enabled", "false");
        if (o.count("/tr")) {
            std::string cmd, args;
            split_tr(o["/tr"], &cmd, &args);
            if (cmd.empty()) { node_unref(t); return fail("Invalid value for /TR option."); }
            set_text(t, "Actions/Exec/Command", cmd);
            if (args.empty()) remove(t, "Actions/Exec/Arguments"); else set_text(t, "Actions/Exec/Arguments", args);
        }
        if (o.count("/rl")) set_text(t, "Principals/Principal/RunLevel", rl == "HIGHEST" ? "HighestAvailable" : "LeastPrivilege");
        HRESULT hr = register_task("\\", path, t, 4 /* TASK_UPDATE */, "", 0, "", nullptr);
        node_unref(t);
        if (hr) return fail_hr(hr);
        say("SUCCESS: The parameters of scheduled task \"" + name + "\" have been changed.\n");
    }
    flush_out();
    return 0;
}
} // namespace

int tt_schtasks_main(void)
{
    std::string verb;
    std::map<std::string, std::string> o;
    want_hresult = false;
    for (int i = 1; i < tt_argc; i++) if (!strcasecmp(tt_argv[i], "/hresult") || !strcasecmp(tt_argv[i], "-hresult")) want_hresult = true;
    /* the options each verb takes: a flag, or one with a value; anything else is an error (M7) */
    static const char *const flags[] = { "/f", "/z", "/it", "/np", "/hresult", "/v", "/enable", "/disable", "/i", "/nh", "/k", nullptr };
    static const char *const valued[] = { "/tn", "/tr", "/sc", "/mo", "/d", "/m", "/st", "/sd", "/ed", "/et", "/du", "/ru", "/rp", "/s", "/u",
                                          "/p", "/xml", "/rl", "/delay", "/fo", "/ri", nullptr };
    auto in_list = [](const char *const *l, const std::string &k) { for (int j = 0; l[j]; j++) if (k == l[j]) return true; return false; };
    for (int i = 1; i < tt_argc; i++) {
        std::string a = tt_argv[i];
        if (a.size() < 2 || (a[0] != '/' && a[0] != '-'))
            return fail("Invalid argument/option - '" + a + "'.\nType \"SCHTASKS /?\" for usage.");
        std::string k = "/";
        for (size_t j = 1; j < a.size(); j++) k += (char)tolower((unsigned char)a[j]);
        static const char *const verbs[] = { "/create", "/delete", "/query", "/run", "/end", "/change", nullptr };
        if (in_list(verbs, k)) { if (!verb.empty()) return fail("Invalid syntax."); verb = k; continue; }
        bool is_flag = in_list(flags, k) && !(k == "/i" && verb == "/create");   /* (/create /I idle minutes) */
        if (k == "/xml" && (i + 1 >= tt_argc || tt_argv[i + 1][0] == '/') && verb == "/query") is_flag = true;   /* /query /xml [ONE] */
        if (is_flag) { o[k] = ""; continue; }
        if (!in_list(valued, k) && k != "/i")
            return fail("Invalid argument/option - '" + a + "'.\nType \"SCHTASKS " + upper(verb.empty() ? std::string("/query") : verb) + " /?\" for usage.");
        if (i + 1 >= tt_argc) return fail("Invalid syntax. Value expected for '" + a + "'.");
        o[k] = tt_argv[++i];
    }
    if (verb.empty() || verb == "/query") return sch_query(o);
    if (verb == "/create") return sch_create(o);
    return sch_simple(verb, o);
}
