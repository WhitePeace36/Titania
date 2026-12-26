/*
 * Windows Installer: the custom action server. A DLL custom action of the other architecture
 * (an x86 DLL in a 64-bit msiexec, an x64 DLL in a 32-bit one) runs, as on Windows, in a
 * custom action server process of its architecture: msiexec.exe of that architecture, started
 * with two inherited pipe handles. The action gets an MSIHANDLE of a remote install session:
 * every call on it (and on the database, view and summary-information handles that come from
 * it) goes over the pipes to the installing process, which makes the call on its real handles.
 * Records stay in the server and travel by value (a fetched record remembers its row in the
 * installer, for MsiViewModify).
 *
 * One server process runs one action; a nested MsiDoAction that needs another server starts it
 * from the installer. A server that dies (a crashing action) fails the action, not the install.
 */
#include "msi.h"
#include "com_server.h"
#include "util/code_ptr.h"
#include <algorithm>
#include <new>
#include <poll.h>
#include <stdlib.h>
#include <unordered_set>
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */

namespace msi {

template <class T>
struct MsiRemoteCtrlAlloc {
    using value_type = T;
    void *buf = nullptr;
    MsiRemoteCtrlAlloc() noexcept = default;
    explicit MsiRemoteCtrlAlloc(void *p) noexcept : buf(p) {}
    template <class U>
    MsiRemoteCtrlAlloc(const MsiRemoteCtrlAlloc<U> &o) noexcept : buf(o.buf) {}
    T *allocate(size_t n) noexcept {
        static_assert(sizeof(T) <= 64 && alignof(T) <= 8, "shared_ptr control block exceeds 64B");
        (void)n;
        return static_cast<T *>(buf);
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const MsiRemoteCtrlAlloc<U> &o) const noexcept { return buf == o.buf; }
    template <class U> bool operator!=(const MsiRemoteCtrlAlloc<U> &o) const noexcept { return buf != o.buf; }
};

static std::shared_ptr<Blob> remote_make_blob()
{
    Blob *raw = new (std::nothrow) Blob();
    if (!raw) return {};
    void *cb = malloc(64);
    if (!cb) { delete raw; return {}; }
    return std::shared_ptr<Blob>(raw, std::default_delete<Blob>{}, MsiRemoteCtrlAlloc<Blob>(cb));
}

template <class F> static F k32(const char *n) { return api<F>("kernel32", n); }
template <class F> static F mapi(const char *n) { return api<F>("msi", n); }

enum : uint32_t {
    OP_CALL = 1, OP_DONE, OP_GET_PROP, OP_SET_PROP, OP_EVAL, OP_DO_ACTION, OP_SEQUENCE, OP_GET_TARGET, OP_SET_TARGET,
    OP_COMP_STATE, OP_SET_STATE, OP_INSTALL_LEVEL, OP_GET_MODE, OP_SET_MODE, OP_LANGUAGE, OP_MESSAGE, OP_FEATURE_COST,
    OP_ACTIVE_DB, OP_OPEN_VIEW, OP_VIEW_EXECUTE, OP_VIEW_FETCH, OP_VIEW_CLOSE, OP_VIEW_COLINFO, OP_VIEW_MODIFY,
    OP_VIEW_ERROR, OP_PRIMARY_KEYS, OP_PERSISTENT, OP_DB_STATE, OP_DB_COMMIT, OP_FORMAT, OP_SUMINFO, OP_SI_COUNT,
    OP_SI_GET, OP_SI_SET, OP_SI_PERSIST, OP_CLOSE, OP_SOURCE_PATH, OP_VERIFY_DISK,
};
/* OP_DONE status */
enum : uint32_t { DONE_RAN = 0, DONE_NO_DLL, DONE_NO_EXPORT };

/* ------------------------------------------------------------------ messages */

struct Wire {
    std::vector<uint8_t> b;
    size_t pos = 0;
    bool bad = false;
    Wire &u(uint32_t v) { uint8_t *p = (uint8_t *)&v; b.insert(b.end(), p, p + 4); return *this; }
    Wire &s(const ustr &v) { u((uint32_t)v.size()); const uint8_t *p = (const uint8_t *)v.data(); b.insert(b.end(), p, p + v.size() * 2); return *this; }
    Wire &rec(const Record *r)
    {
        if (!r) return u(~0u);
        u(r->count()).u(r->host);
        for (const Field &f : r->f) {
            u(f.k);
            if (f.k == Field::INT) u((uint32_t)f.i);
            else if (f.k == Field::STR || f.k == Field::STORAGE) s(f.s);
            else if (f.k == Field::STREAM) {
                size_t n = f.blob ? f.blob->data.size() : 0;
                u((uint32_t)n).u((uint32_t)f.rpos);
                if (n) b.insert(b.end(), f.blob->data.begin(), f.blob->data.end());
            }
        }
        return *this;
    }
    bool need(size_t n) { if (bad || b.size() - pos < n) { bad = true; return false; } return true; }
    uint32_t gu() { uint32_t v = 0; if (need(4)) { memcpy(&v, b.data() + pos, 4); pos += 4; } return v; }
    int gi() { return (int)gu(); }
    ustr gs()
    {
        uint32_t n = gu();
        size_t bytes = 0;
        if (bad || !tt::checked_mul((size_t)n, (size_t)2, &bytes) || !need(bytes)) { bad = true; return ustr(); }
        ustr v(n, u'\0');
        if (n) memcpy(v.data(), b.data() + pos, bytes);
        pos += bytes;
        return v;
    }
    /* null when the record was null or the message is malformed */
    Ptr<Record> grec()
    {
        uint32_t n = gu();
        if (n == ~0u || bad || n > 65535) return Ptr<Record>();
        Ptr<Record> r(new (std::nothrow) Record(n));
        if (!r) { bad = true; return Ptr<Record>(); }
        r->host = gu();
        for (Field &f : r->f) {
            uint32_t k = gu();
            if (bad) return Ptr<Record>();
            if (k == Field::INT) { f.k = Field::INT; f.i = gi(); }
            else if (k == Field::STR || k == Field::STORAGE) { f.k = (Field::Kind)k; f.s = gs(); }
            else if (k == Field::STREAM) {
                uint32_t len = gu(), rpos = gu();
                if (!need(len)) return Ptr<Record>();
                f.k = Field::STREAM;
                f.blob = remote_make_blob();
                if (!f.blob) { bad = true; return Ptr<Record>(); }
                f.blob->data.assign(b.begin() + pos, b.begin() + pos + len);
                f.rpos = rpos;
                pos += len;
            } else if (k != Field::NUL) { bad = true; return Ptr<Record>(); }
        }
        return bad ? Ptr<Record>() : r;
    }
};

static bool pipe_write(void *h, const void *p, size_t n)
{
    typedef BOOL (WINAPI *wf_t)(void *, const void *, DWORD, DWORD *, void *);
    const uint8_t *c = (const uint8_t *)p;
    while (n) {
        DWORD done = 0;
        if (!k32<wf_t>("WriteFile")(h, c, (DWORD)std::min<size_t>(n, 1 << 20), &done, nullptr) || !done) return false;
        c += done; n -= done;
    }
    return true;
}
/* review 75 F5: the installer waits for the server's pipe and for the server process together. A child the
 * action started may hold the pipe's write end (inherited handles), so the end of the server is not always an
 * end of file: when the process is gone and nothing is left to read, the server is gone. false then. */
static bool server_readable(void *pipe, void *proc)
{
    if (!proc) return true;
    int pfd = -1, xfd = -1;
    {
        tt::Ref f = tt::handle(pipe, TT_OBJ_FILE), x = tt::handle(proc, TT_OBJ_PROCESS);
        if (f) pfd = f->u.file.fd;
        if (x) xfd = x->u.process.pidfd;
    }
    if (pfd < 0 || xfd < 0) return true;   /* no pidfd (old kernel): a plain blocking read */
    for (;;) {
        struct pollfd fds[2] = { { pfd, POLLIN, 0 }, { xfd, POLLIN, 0 } };
        int r = poll(fds, 2, -1);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return true;
        if (fds[0].revents) return true;   /* data, or the end of the pipe */
        if (fds[1].revents) {             /* the process ended: whatever it wrote is still there to read */
            struct pollfd last = { pfd, POLLIN, 0 };
            return poll(&last, 1, 0) > 0;
        }
    }
}
static bool pipe_read(void *h, void *p, size_t n, void *proc = nullptr)
{
    typedef BOOL (WINAPI *rf_t)(void *, void *, DWORD, DWORD *, void *);
    uint8_t *c = (uint8_t *)p;
    while (n) {
        if (!server_readable(h, proc)) return false;
        DWORD done = 0;
        if (!k32<rf_t>("ReadFile")(h, c, (DWORD)std::min<size_t>(n, 1 << 20), &done, nullptr) || !done) return false;
        c += done; n -= done;
    }
    return true;
}
static bool send_msg(void *h, const Wire &w)
{
    uint32_t n = (uint32_t)w.b.size();
    return pipe_write(h, &n, 4) && pipe_write(h, w.b.data(), n);
}
static bool recv_msg(void *h, Wire &w, void *proc = nullptr)
{
    uint32_t n;
    if (!pipe_read(h, &n, 4, proc) || n > (256u << 20)) return false;
    w.b.resize(n);
    w.pos = 0;
    w.bad = false;
    return pipe_read(h, w.b.data(), n, proc);
}

/* ------------------------------------------------------------------ the server side */

static void *srv_rd, *srv_wr;
static bool srv_up;
static pthread_mutex_t srv_lock = PTHREAD_MUTEX_INITIALIZER;

struct Remote : Obj {
    DWORD host;
    ObjType kind;
    bool owned;     /* the installer made it for us: closed with us (the session handle is the installer's) */
    Remote(DWORD h, ObjType k, bool o) : Obj(O_REMOTE), host(h), kind(k), owned(o) {}
    ~Remote() override;
};

/* one call: the request (opcode first), the reply; false when the installer is gone */
static bool rpc(Wire &req, Wire &rep)
{
    tt::ScopedLock l(srv_lock);
    if (!srv_up) return false;
    if (!send_msg(srv_wr, req) || !recv_msg(srv_rd, rep)) { srv_up = false; return false; }
    return true;
}

Remote::~Remote()
{
    if (!owned || !host) return;
    Wire q, r;
    q.u(OP_CLOSE).u(host);
    rpc(q, r);
}

bool remote_client_active()
{
    tt::ScopedLock l(srv_lock);
    return srv_up;
}
DWORD remote_of(DWORD h, ObjType kind)
{
    Obj *o = handle_get(h, O_REMOTE);
    if (!o) return 0;
    Remote *r = static_cast<Remote *>(o);
    DWORD v = r->kind == kind || (kind == O_DB && r->kind == O_PACKAGE) ? r->host : 0;
    o->release();
    return v;
}
static DWORD new_remote(DWORD host, ObjType kind)
{
    if (!host) return 0;
    Ptr<Remote> r(new (std::nothrow) Remote(host, kind, true));
    if (!r) { Wire q, rep; q.u(OP_CLOSE).u(host); rpc(q, rep); return 0; }
    return handle_new(r.get());
}
static DWORD new_record(const Ptr<Record> &r) { return r ? handle_new(r.get()) : 0; }

/* the remote half of each MSI function: the caller found that its handle is remote */
UINT r_get_property(DWORD rh, const ustr &name, ustr &v)
{
    Wire q, a; q.u(OP_GET_PROP).u(rh).s(name);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(); v = a.gs();
    return a.bad ? (UINT)ERROR_INVALID_HANDLE : e;
}
UINT r_set_property(DWORD rh, const ustr &name, const ustr &v)
{
    Wire q, a; q.u(OP_SET_PROP).u(rh).s(name).s(v);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
int r_evaluate(DWORD rh, const ustr &c)
{
    Wire q, a; q.u(OP_EVAL).u(rh).s(c);
    return rpc(q, a) ? a.gi() : 3;
}
UINT r_do_action(DWORD rh, const ustr &act)
{
    Wire q, a; q.u(OP_DO_ACTION).u(rh).s(act);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_sequence(DWORD rh, const ustr &t, int mode)
{
    Wire q, a; q.u(OP_SEQUENCE).u(rh).s(t).u(mode);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_get_target(DWORD rh, const ustr &dir, ustr &v, bool source)
{
    Wire q, a; q.u(source ? OP_SOURCE_PATH : OP_GET_TARGET).u(rh).s(dir);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(); v = a.gs();
    return e;
}
UINT r_set_target(DWORD rh, const ustr &dir, const ustr &path)
{
    Wire q, a; q.u(OP_SET_TARGET).u(rh).s(dir).s(path);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_comp_state(DWORD rh, const ustr &c, int *inst, int *act, bool feature)
{
    Wire q, a; q.u(OP_COMP_STATE).u(rh).s(c).u(feature);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(); int i = a.gi(), x = a.gi();
    if (!e) { if (inst) *inst = i; if (act) *act = x; }
    return e;
}
UINT r_set_state(DWORD rh, const ustr &c, int state, bool feature)
{
    Wire q, a; q.u(OP_SET_STATE).u(rh).s(c).u(state).u(feature);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_verify_disk_space(DWORD rh)
{
    Wire q, a; q.u(OP_VERIFY_DISK).u(rh);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_install_level(DWORD rh, int level)
{
    Wire q, a; q.u(OP_INSTALL_LEVEL).u(rh).u(level);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
BOOL r_get_mode(DWORD rh, int mode)
{
    Wire q, a; q.u(OP_GET_MODE).u(rh).u(mode);
    return rpc(q, a) ? (BOOL)a.gu() : FALSE;
}
UINT r_set_mode(DWORD rh, int mode, BOOL on)
{
    Wire q, a; q.u(OP_SET_MODE).u(rh).u(mode).u(on);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
WORD r_language(DWORD rh)
{
    Wire q, a; q.u(OP_LANGUAGE).u(rh);
    return rpc(q, a) ? (WORD)a.gu() : 0;
}
int r_process_message(DWORD rh, int type, const Record *rec)
{
    Wire q, a; q.u(OP_MESSAGE).u(rh).u(type).rec(rec);
    return rpc(q, a) ? a.gi() : -1;
}
UINT r_feature_cost(DWORD rh, const ustr &f, int tree, int state, int *cost)
{
    Wire q, a; q.u(OP_FEATURE_COST).u(rh).s(f).u(tree).u(state);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(); int c = a.gi();
    if (!e && cost) *cost = c;
    return e;
}
DWORD r_active_db(DWORD rh)
{
    Wire q, a; q.u(OP_ACTIVE_DB).u(rh);
    return rpc(q, a) ? new_remote(a.gu(), O_DB) : 0;
}
UINT r_open_view(DWORD rh, const ustr &sql, DWORD *ph)
{
    Wire q, a; q.u(OP_OPEN_VIEW).u(rh).s(sql);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(); DWORD hv = a.gu();
    if (!e) {
        *ph = new_remote(hv, O_VIEW);
        if (hv && !*ph) return 14 /* ERROR_OUTOFMEMORY */;
    }
    return e;
}
UINT r_view_execute(DWORD rh, const Record *params)
{
    Wire q, a; q.u(OP_VIEW_EXECUTE).u(rh).rec(params);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_view_fetch(DWORD rh, DWORD *phrec)
{
    Wire q, a; q.u(OP_VIEW_FETCH).u(rh);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu();
    if (!e) { Ptr<Record> r = a.grec(); if (!r) return E_FUNCTION_FAILED; *phrec = new_record(r); }
    return e;
}
UINT r_view_close(DWORD rh)
{
    Wire q, a; q.u(OP_VIEW_CLOSE).u(rh);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_view_colinfo(DWORD rh, int kind, DWORD *phrec)
{
    Wire q, a; q.u(OP_VIEW_COLINFO).u(rh).u(kind);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu();
    if (!e) { Ptr<Record> r = a.grec(); if (!r) return E_FUNCTION_FAILED; r->host = 0; *phrec = new_record(r); }
    return e;
}
UINT r_view_modify(DWORD rh, int mode, Record *rec)
{
    Wire q, a; q.u(OP_VIEW_MODIFY).u(rh).u(mode).rec(rec);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu();
    Ptr<Record> r = a.grec();   /* the record as the modification left it (MSIMODIFY_REFRESH, SEEK) */
    if (r && r->f.size() == rec->f.size()) { rec->f = r->f; rec->host = r->host; }
    if (r) r->host = 0;   /* the reply's copy: the row stays rec's */
    return e;
}
int r_view_error(DWORD rh, ustr &col)
{
    Wire q, a; q.u(OP_VIEW_ERROR).u(rh);
    if (!rpc(q, a)) return -1;
    int e = a.gi(); col = a.gs();
    return e;
}
UINT r_primary_keys(DWORD rh, const ustr &table, DWORD *phrec)
{
    Wire q, a; q.u(OP_PRIMARY_KEYS).u(rh).s(table);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu();
    if (!e) { Ptr<Record> r = a.grec(); if (!r) return E_FUNCTION_FAILED; r->host = 0; *phrec = new_record(r); }
    return e;
}
int r_table_persistent(DWORD rh, const ustr &table)
{
    Wire q, a; q.u(OP_PERSISTENT).u(rh).s(table);
    return rpc(q, a) ? a.gi() : 3;
}
int r_db_state(DWORD rh)
{
    Wire q, a; q.u(OP_DB_STATE).u(rh);
    return rpc(q, a) ? a.gi() : -1;
}
UINT r_db_commit(DWORD rh)
{
    Wire q, a; q.u(OP_DB_COMMIT).u(rh);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_format_record(DWORD rh, const Record *rec, ustr &out)
{
    Wire q, a; q.u(OP_FORMAT).u(rh).rec(rec);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(); out = a.gs();
    return e;
}
UINT r_suminfo(DWORD rh, UINT updates, DWORD *ph)
{
    Wire q, a; q.u(OP_SUMINFO).u(rh).u(updates);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(); DWORD h = a.gu();
    if (!e) {
        *ph = new_remote(h, O_SUMINFO);
        if (h && !*ph) return 14 /* ERROR_OUTOFMEMORY */;
    }
    return e;
}
UINT r_si_count(DWORD rh, UINT *count)
{
    Wire q, a; q.u(OP_SI_COUNT).u(rh);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(), n = a.gu();
    if (!e && count) *count = n;
    return e;
}
UINT r_si_get(DWORD rh, UINT pid, UINT *type, int *iv, DWORD ft[2], ustr *s, bool &is_str)
{
    is_str = false;
    Wire q, a; q.u(OP_SI_GET).u(rh).u(pid);
    if (!rpc(q, a)) return ERROR_INVALID_HANDLE;
    UINT e = a.gu(), t = a.gu(); int i = a.gi(); DWORD lo = a.gu(), hi = a.gu(); ustr v = a.gs();
    if (e) return e;
    if (type) *type = t;
    if (iv) *iv = (t == 2 || t == 3 || t == 19) ? i : 0;
    if (t == 64) { if (ft) { ft[0] = lo; ft[1] = hi; } }
    else if (t == 30) { is_str = true; *s = v; }
    return e;
}
UINT r_si_set(DWORD rh, UINT pid, UINT type, int iv, const DWORD *ft, const ustr *s)
{
    Wire q, a; q.u(OP_SI_SET).u(rh).u(pid).u(type).u(iv).u(ft != nullptr).u(ft ? ft[0] : 0).u(ft ? ft[1] : 0).u(s != nullptr).s(s ? *s : ustr());
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}
UINT r_si_persist(DWORD rh)
{
    Wire q, a; q.u(OP_SI_PERSIST).u(rh);
    return rpc(q, a) ? a.gu() : (UINT)ERROR_INVALID_HANDLE;
}

/* a fetched record of the server is gone: the installer closes its handle of the row (review 75 F5: they piled up
 * until the action ended) */
static void release_host_record(DWORD host)
{
    Wire q, r;
    q.u(OP_CLOSE).u(host);
    rpc(q, r);
}

/* msiexec.exe -Embedding <RD><WR> E (src/msi_remote.cpp's launch): run the actions the installer sends until it closes the pipe */
int ca_server_main(void *rd, void *wr)
{
    /* review 75 F5: the pipe ends are not inherited by what the action starts (a child that kept the write end
     * open hid the server's end from the installer) */
    typedef BOOL (WINAPI *shi_t)(void *, DWORD, DWORD);
    k32<shi_t>("SetHandleInformation")(rd, 1 /* HANDLE_FLAG_INHERIT */, 0);
    k32<shi_t>("SetHandleInformation")(wr, 1, 0);
    tt_com_mta_hold mta;   /* the custom action server is a COM process */
    srv_rd = rd; srv_wr = wr; srv_up = true;
    record_host_release = release_host_record;
    typedef void *(WINAPI *ll_t)(const WCHAR *);
    for (;;) {
        Wire m;
        {
            tt::ScopedLock l(srv_lock);
            if (!srv_up || !recv_msg(srv_rd, m)) break;
        }
        if (m.gu() != OP_CALL) break;
        DWORD hinst = m.gu();
        ustr dll = m.gs(), entry = m.gs();
        if (m.bad) break;
        Wire done;
        done.u(OP_DONE);
        void *h = k32<ll_t>("LoadLibraryW")(wc(dll));
        void *fn = h ? k32<void *(WINAPI *)(void *, const char *)>("GetProcAddress")(h, u8(entry).c_str()) : nullptr;
        if (!h) done.u(DONE_NO_DLL).u(k32<DWORD (WINAPI *)(void)>("GetLastError")());
        else if (!fn || !tt_code_callable(fn)) done.u(DONE_NO_EXPORT).u(0);
        else {
            Ptr<Remote> session(new (std::nothrow) Remote(hinst, O_PACKAGE, false));
            if (!session) {
                done.u(DONE_RAN).u(14 /* ERROR_OUTOFMEMORY */);
            } else {
                DWORD hs = handle_new(session.get());
                session = Ptr<Remote>();
                struct CaCall { UINT (WINAPI *fn)(DWORD); DWORD hs; UINT r; };
                CaCall cc = { (UINT (WINAPI *)(DWORD))fn, hs, E_INSTALL_FAILURE };
                DWORD ex = 0;
                UINT r = tt_seh_guard([](void *a) { tt::AppCall app; CaCall *c = (CaCall *)a; c->r = c->fn(c->hs); }, &cc, nullptr, nullptr, &ex)
                    ? cc.r : E_INSTALL_FAILURE;
                /* what the action leaves open is closed now, as Windows closes a custom action's handles */
                handle_close_all();
                done.u(DONE_RAN).u(r);
            }
        }
        if (h) k32<BOOL (WINAPI *)(void *)>("FreeLibrary")(h);
        tt::ScopedLock l(srv_lock);
        if (!srv_up || !send_msg(srv_wr, done)) break;
    }
    return 0;
}

/* ------------------------------------------------------------------ the installer side */

namespace {
struct Session {
    std::unordered_set<DWORD> owned;   /* handles made for the server: closed when the action ends */
    bool owns(DWORD h) const { return owned.count(h) != 0; }
    void add(DWORD h) { if (h) owned.insert(h); }
};
}

/* a record from the server as a handle of this process (closed by the caller) */
static DWORD host_record(const Ptr<Record> &r) { return r ? handle_new(r.get()) : 0; }
static Ptr<Record> record_obj(DWORD h) { return Ptr<Record>(static_cast<Record *>(handle_get(h, O_RECORD))); }

template <class F> static ustr get_str(F f)
{
    WCHAR small[256];
    DWORD n = 256;
    UINT e = f(small, &n);
    if (e == ERROR_SUCCESS) return ustr((const char16_t *)small, n);
    if (e != ERROR_MORE_DATA) return ustr();
    std::vector<WCHAR> big(n + 1);
    n++;
    if (f(big.data(), &n) != ERROR_SUCCESS) return ustr();
    return ustr((const char16_t *)big.data(), n);
}

/* one request from the server; the reply goes into a */
static void serve(Session &s, DWORD hinst, Wire &q, Wire &a)
{
    uint32_t op = q.gu();
    DWORD h = q.gu();
    /* the server may use the session handle and the handles made for it, nothing else of ours */
    if (h != hinst && !s.owns(h)) h = 0xFFFFFFF0u;
    switch (op) {
    case OP_GET_PROP: {
        ustr n = q.gs(), v;
        UINT e = 0;
        v = get_str([&](WCHAR *b, DWORD *l) { e = mapi<UINT (WINAPI *)(DWORD, const WCHAR *, WCHAR *, DWORD *)>("MsiGetPropertyW")(h, wc(n), b, l); return e; });
        a.u(e == ERROR_MORE_DATA ? 0 : e).s(v);
        break;
    }
    case OP_SET_PROP: { ustr n = q.gs(), v = q.gs(); a.u(mapi<UINT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *)>("MsiSetPropertyW")(h, wc(n), wc(v))); break; }
    case OP_EVAL: { ustr c = q.gs(); a.u(mapi<int (WINAPI *)(DWORD, const WCHAR *)>("MsiEvaluateConditionW")(h, wc(c))); break; }
    case OP_DO_ACTION: { ustr c = q.gs(); a.u(mapi<UINT (WINAPI *)(DWORD, const WCHAR *)>("MsiDoActionW")(h, wc(c))); break; }
    case OP_SEQUENCE: { ustr t = q.gs(); int m = q.gi(); a.u(mapi<UINT (WINAPI *)(DWORD, const WCHAR *, int)>("MsiSequenceW")(h, wc(t), m)); break; }
    case OP_GET_TARGET: case OP_SOURCE_PATH: {
        ustr d = q.gs();
        UINT e = 0;
        const char *fn = op == OP_GET_TARGET ? "MsiGetTargetPathW" : "MsiGetSourcePathW";
        ustr v = get_str([&](WCHAR *b, DWORD *l) { e = mapi<UINT (WINAPI *)(DWORD, const WCHAR *, WCHAR *, DWORD *)>(fn)(h, wc(d), b, l); return e; });
        a.u(e == ERROR_MORE_DATA ? 0 : e).s(v);
        break;
    }
    case OP_SET_TARGET: { ustr d = q.gs(), p = q.gs(); a.u(mapi<UINT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *)>("MsiSetTargetPathW")(h, wc(d), wc(p))); break; }
    case OP_COMP_STATE: {
        ustr c = q.gs(); bool f = q.gu();
        int i = 0, x = 0;
        UINT e = mapi<UINT (WINAPI *)(DWORD, const WCHAR *, int *, int *)>(f ? "MsiGetFeatureStateW" : "MsiGetComponentStateW")(h, wc(c), &i, &x);
        a.u(e).u(i).u(x);
        break;
    }
    case OP_SET_STATE: {
        ustr c = q.gs(); int st = q.gi(); bool f = q.gu();
        a.u(mapi<UINT (WINAPI *)(DWORD, const WCHAR *, int)>(f ? "MsiSetFeatureStateW" : "MsiSetComponentStateW")(h, wc(c), st));
        break;
    }
    case OP_VERIFY_DISK: a.u(mapi<UINT (WINAPI *)(DWORD)>("MsiVerifyDiskSpace")(h)); break;
    case OP_INSTALL_LEVEL: { int l = q.gi(); a.u(mapi<UINT (WINAPI *)(DWORD, int)>("MsiSetInstallLevel")(h, l)); break; }
    case OP_GET_MODE: { int m = q.gi(); a.u(mapi<BOOL (WINAPI *)(DWORD, int)>("MsiGetMode")(h, m)); break; }
    case OP_SET_MODE: { int m = q.gi(); BOOL on = q.gu(); a.u(mapi<UINT (WINAPI *)(DWORD, int, BOOL)>("MsiSetMode")(h, m, on)); break; }
    case OP_LANGUAGE: a.u(mapi<WORD (WINAPI *)(DWORD)>("MsiGetLanguage")(h)); break;
    case OP_MESSAGE: {
        int t = q.gi();
        DWORD hr = host_record(q.grec());
        a.u(mapi<int (WINAPI *)(DWORD, int, DWORD)>("MsiProcessMessage")(h, t, hr));
        if (hr) handle_close(hr);
        break;
    }
    case OP_FEATURE_COST: {
        ustr f = q.gs(); int tree = q.gi(), st = q.gi(), c = 0;
        a.u(mapi<UINT (WINAPI *)(DWORD, const WCHAR *, int, int, int *)>("MsiGetFeatureCostW")(h, wc(f), tree, st, &c)).u(c);
        break;
    }
    case OP_ACTIVE_DB: { DWORD d = mapi<DWORD (WINAPI *)(DWORD)>("MsiGetActiveDatabase")(h); s.add(d); a.u(d); break; }
    case OP_OPEN_VIEW: {
        ustr sql = q.gs(); DWORD v = 0;
        UINT e = mapi<UINT (WINAPI *)(DWORD, const WCHAR *, DWORD *)>("MsiDatabaseOpenViewW")(h, wc(sql), &v);
        s.add(v);
        a.u(e).u(v);
        break;
    }
    case OP_VIEW_EXECUTE: {
        DWORD hr = host_record(q.grec());
        a.u(mapi<UINT (WINAPI *)(DWORD, DWORD)>("MsiViewExecute")(h, hr));
        if (hr) handle_close(hr);
        break;
    }
    case OP_VIEW_FETCH: {
        DWORD hr = 0;
        UINT e = mapi<UINT (WINAPI *)(DWORD, DWORD *)>("MsiViewFetch")(h, &hr);
        a.u(e);
        if (!e) {
            s.add(hr);   /* kept: MsiViewModify on the server's copy goes to this row */
            Ptr<Record> r = record_obj(hr);
            Record copy(r ? r->count() : 0);
            if (r) copy.f = r->f;
            copy.host = hr;
            a.rec(&copy);
            copy.host = 0;   /* a copy for the wire: no release on its destruction */
        }
        break;
    }
    case OP_VIEW_CLOSE: a.u(mapi<UINT (WINAPI *)(DWORD)>("MsiViewClose")(h)); break;
    case OP_VIEW_COLINFO: case OP_PRIMARY_KEYS: {
        DWORD hr = 0;
        UINT e;
        if (op == OP_VIEW_COLINFO) { int k = q.gi(); e = mapi<UINT (WINAPI *)(DWORD, int, DWORD *)>("MsiViewGetColumnInfo")(h, k, &hr); }
        else { ustr t = q.gs(); e = mapi<UINT (WINAPI *)(DWORD, const WCHAR *, DWORD *)>("MsiDatabaseGetPrimaryKeysW")(h, wc(t), &hr); }
        a.u(e);
        if (!e) { Ptr<Record> r = record_obj(hr); a.rec(r.get()); handle_close(hr); }
        break;
    }
    case OP_VIEW_MODIFY: {
        int mode = q.gi();
        Ptr<Record> in = q.grec();
        if (!in) { a.u(ERROR_INVALID_HANDLE).u(~0u); break; }
        DWORD hr = 0;
        bool temp = false;
        Ptr<Record> target;
        if (in->host && s.owns(in->host) && (target = record_obj(in->host))) {
            target->f = in->f;   /* the server's values, on the record that knows its row */
            hr = in->host;
        } else { in->host = 0; hr = host_record(in); temp = true; target = in; }
        UINT e = mapi<UINT (WINAPI *)(DWORD, int, DWORD)>("MsiViewModify")(h, mode, hr);
        in->host = 0;
        Record copy(target->count());
        copy.f = target->f;
        copy.host = temp ? 0 : hr;
        a.u(e).rec(&copy);
        copy.host = 0;
        if (temp) handle_close(hr);
        break;
    }
    case OP_VIEW_ERROR: {
        WCHAR b[128]; DWORD n = 128;
        int e = mapi<int (WINAPI *)(DWORD, WCHAR *, DWORD *)>("MsiViewGetErrorW")(h, b, &n);
        a.u(e).s(e == -1 || e == -2 || e == -3 ? ustr() : ustr((const char16_t *)b, n));
        break;
    }
    case OP_PERSISTENT: { ustr t = q.gs(); a.u(mapi<int (WINAPI *)(DWORD, const WCHAR *)>("MsiDatabaseIsTablePersistentW")(h, wc(t))); break; }
    case OP_DB_STATE: a.u(mapi<int (WINAPI *)(DWORD)>("MsiGetDatabaseState")(h)); break;
    case OP_DB_COMMIT: a.u(mapi<UINT (WINAPI *)(DWORD)>("MsiDatabaseCommit")(h)); break;
    case OP_FORMAT: {
        DWORD hr = host_record(q.grec());
        UINT e = 0;
        ustr v = get_str([&](WCHAR *b, DWORD *l) { e = mapi<UINT (WINAPI *)(DWORD, DWORD, WCHAR *, DWORD *)>("MsiFormatRecordW")(h, hr, b, l); return e; });
        if (hr) handle_close(hr);
        a.u(hr ? (e == ERROR_MORE_DATA ? 0 : e) : (UINT)ERROR_INVALID_HANDLE).s(v);
        break;
    }
    case OP_SUMINFO: {
        UINT up = q.gu(); DWORD si = 0;
        UINT e = mapi<UINT (WINAPI *)(DWORD, const WCHAR *, UINT, DWORD *)>("MsiGetSummaryInformationW")(h, nullptr, up, &si);
        s.add(si);
        a.u(e).u(si);
        break;
    }
    case OP_SI_COUNT: { UINT n = 0; a.u(mapi<UINT (WINAPI *)(DWORD, UINT *)>("MsiSummaryInfoGetPropertyCount")(h, &n)).u(n); break; }
    case OP_SI_GET: {
        UINT pid = q.gu(), t = 0; int iv = 0; DWORD ft[2] = {};
        UINT e = 0;
        typedef UINT (WINAPI *g_t)(DWORD, UINT, UINT *, int *, DWORD *, WCHAR *, DWORD *);
        ustr v = get_str([&](WCHAR *b, DWORD *l) { e = mapi<g_t>("MsiSummaryInfoGetPropertyW")(h, pid, &t, &iv, ft, b, l); return e; });
        a.u(e == ERROR_MORE_DATA ? 0 : e).u(t).u(iv).u(ft[0]).u(ft[1]).s(v);
        break;
    }
    case OP_SI_SET: {
        UINT pid = q.gu(), t = q.gu(); int iv = q.gi(); bool hasft = q.gu(); DWORD ft[2]; ft[0] = q.gu(); ft[1] = q.gu();
        bool hass = q.gu(); ustr v = q.gs();
        typedef UINT (WINAPI *s_t)(DWORD, UINT, UINT, int, DWORD *, const WCHAR *);
        a.u(mapi<s_t>("MsiSummaryInfoSetPropertyW")(h, pid, t, iv, hasft ? ft : nullptr, hass ? wc(v) : nullptr));
        break;
    }
    case OP_SI_PERSIST: a.u(mapi<UINT (WINAPI *)(DWORD)>("MsiSummaryInfoPersist")(h)); break;
    case OP_CLOSE:
        if (h != hinst && s.owns(h)) { s.owned.erase(h); handle_close(h); a.u(ERROR_SUCCESS); }
        else a.u(ERROR_INVALID_HANDLE);
        break;
    default: a.u(ERROR_INVALID_FUNCTION);
    }
}

/* run entry of dll (a DLL of the other architecture, machine) in a custom action server; the
 * action's result in *result. false when the server could not run it (logged). */
bool ca_server_call(Package *p, DWORD hinst, const ustr &dll, const ustr &entry, WORD machine, UINT *result)
{
    typedef BOOL (WINAPI *cp_t)(void *, void *, void *, DWORD);
    typedef BOOL (WINAPI *ch_t)(void *);
    void *h2s_r = nullptr, *h2s_w = nullptr, *s2h_r = nullptr, *s2h_w = nullptr;
    if (!k32<cp_t>("CreatePipe")(&h2s_r, &h2s_w, nullptr, 0) || !k32<cp_t>("CreatePipe")(&s2h_r, &s2h_w, nullptr, 0)) {
        p->log("Custom action server: cannot create pipes");
        if (h2s_r) { k32<ch_t>("CloseHandle")(h2s_r); k32<ch_t>("CloseHandle")(h2s_w); }
        return false;
    }
    typedef BOOL (WINAPI *shi_t)(void *, DWORD, DWORD);
    k32<shi_t>("SetHandleInformation")(h2s_r, 1, 1);
    k32<shi_t>("SetHandleInformation")(s2h_w, 1, 1);
    /* the 64-bit one from a 32-bit process through Sysnative: system32 is SysWOW64 there (WOW64 redirection) */
    ustr exe = machine == 0x14C ? u"C:\\windows\\SysWOW64\\msiexec.exe" : TT_64 ? u"C:\\windows\\system32\\msiexec.exe" : u"C:\\windows\\Sysnative\\msiexec.exe";
    /* the shape of Windows' custom action server command line, "msiexec.exe -Embedding <32 hex digits> E": the
     * two pipe handles as 16 hex digits each (audit 7.2: "/titania-ca-server" was visible to every process list) */
    char args[64];
    snprintf(args, sizeof args, " -Embedding %016llX%016llX E", (unsigned long long)(uintptr_t)h2s_r, (unsigned long long)(uintptr_t)s2h_w);
    ustr cl = u"\"" + exe + u"\"" + u16(args);
    std::vector<WCHAR> buf(cl.begin(), cl.end());
    buf.push_back(0);

    /* only the server's two pipe ends are inherited (PROC_THREAD_ATTRIBUTE_HANDLE_LIST) */
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; void *in, *out, *err; void *attrs; } si = {};
    si.cb = sizeof si;
    SIZE_T asz = 0;
    typedef BOOL (WINAPI *ia_t)(void *, DWORD, DWORD, SIZE_T *);
    typedef BOOL (WINAPI *ua_t)(void *, DWORD, DWORD_PTR, void *, SIZE_T, void *, SIZE_T *);
    k32<ia_t>("InitializeProcThreadAttributeList")(nullptr, 1, 0, &asz);
    std::vector<uint8_t> alist(asz ? asz : 64);
    void *inh[2] = { h2s_r, s2h_w };
    bool listed = k32<ia_t>("InitializeProcThreadAttributeList")(alist.data(), 1, 0, &asz) &&
                  k32<ua_t>("UpdateProcThreadAttribute")(alist.data(), 0, 0x20002 /* PROC_THREAD_ATTRIBUTE_HANDLE_LIST */, inh, sizeof inh, nullptr, nullptr);
    if (listed) si.attrs = alist.data();
    struct { void *p, *t; DWORD pid, tid; } pi = {};
    typedef BOOL (WINAPI *cpw_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    tt_spawn_no_job = true;   /* the Windows Installer service starts it */
    BOOL ok = k32<cpw_t>("CreateProcessW")(nullptr, buf.data(), nullptr, nullptr, TRUE, listed ? 0x80000 /* EXTENDED_STARTUPINFO_PRESENT */ : 0,
                                          nullptr, nullptr, &si, &pi);
    tt_spawn_no_job = false;
    if (listed) k32<void (WINAPI *)(void *)>("DeleteProcThreadAttributeList")(alist.data());
    k32<ch_t>("CloseHandle")(h2s_r);
    k32<ch_t>("CloseHandle")(s2h_w);
    if (!ok) {
        p->log("Custom action server: cannot start %s", u8(exe).c_str());
        k32<ch_t>("CloseHandle")(h2s_w); k32<ch_t>("CloseHandle")(s2h_r);
        return false;
    }
    k32<ch_t>("CloseHandle")(pi.t);
    p->log("Custom action server: %s (process %u) runs %s!%s", machine == 0x14C ? "32-bit" : "64-bit", pi.pid, u8(dll).c_str(), u8(entry).c_str());

    Session s;
    bool done = false;
    Wire call;
    call.u(OP_CALL).u(hinst).s(dll).s(entry);
    if (send_msg(h2s_w, call)) {
        for (;;) {
            Wire q;
            if (!recv_msg(s2h_r, q, pi.p)) break;
            if (q.b.size() >= 4 && *(const uint32_t *)q.b.data() == OP_DONE) {
                q.gu();
                uint32_t st = q.gu(), v = q.gu();
                if (q.bad) break;
                if (st == DONE_RAN) { *result = v; done = true; }
                else if (st == DONE_NO_DLL) p->log("Custom action server: cannot load %s (error %u)", u8(dll).c_str(), v);
                else p->log("Custom action server: %s has no export %s", u8(dll).c_str(), u8(entry).c_str());
                if (st != DONE_RAN) { *result = E_INSTALL_FAILURE; done = true; }
                break;
            }
            Wire a;
            serve(s, hinst, q, a);
            if (!send_msg(h2s_w, a)) break;
        }
    }
    k32<ch_t>("CloseHandle")(h2s_w);   /* the server's loop ends */
    k32<ch_t>("CloseHandle")(s2h_r);
    for (DWORD hh : s.owned) handle_close(hh);
    typedef DWORD (WINAPI *wait_t)(void *, DWORD);
    if (k32<wait_t>("WaitForSingleObject")(pi.p, 10000) != 0) k32<BOOL (WINAPI *)(void *, UINT)>("TerminateProcess")(pi.p, 1);
    if (!done) {
        DWORD code = 0;
        k32<BOOL (WINAPI *)(void *, DWORD *)>("GetExitCodeProcess")(pi.p, &code);
        p->log("Custom action server: ended (exit code %#x) before %s returned", code, u8(entry).c_str());
    }
    k32<ch_t>("CloseHandle")(pi.p);
    return done;
}

} // namespace msi
