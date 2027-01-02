/*
 * msi.dll: MSIHANDLEs and the database API (MsiOpenDatabase, views, records, summary information).
 * Handles are small integers in a process-wide table; each refers to a reference-counted object.
 */
#include "msi.h"
#include "util/sysv_lock.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/mb_tail.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <new>
#include <errno.h>

using namespace msi;

namespace msi {

static pthread_mutex_t handles_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<Obj *> handles(1);
static std::vector<DWORD> free_handles;

DWORD handle_new(Obj *o)
{
    tt::SysvScopedLock l(handles_lock);
    if (!free_handles.empty()) {
        o->add_ref();
        DWORD h = free_handles.back();
        free_handles.pop_back();
        handles[h] = o;
        return h;
    }
    if (!tt::try_vec_grow(handles, handles.size() + 1)) return 0;
    o->add_ref();
    handles.push_back(o);
    return (DWORD)handles.size() - 1;
}
Obj *handle_get(DWORD h, ObjType t)
{
    tt::SysvScopedLock l(handles_lock);
    if (!h || h >= handles.size() || !handles[h] || handles[h]->type != t) return nullptr;
    handles[h]->add_ref();
    return handles[h];
}
bool handle_close(DWORD h)
{
    Obj *o;
    {
        tt::SysvScopedLock l(handles_lock);
        if (!h || h >= handles.size() || !handles[h]) return false;
        o = handles[h];
        handles[h] = nullptr;
        if (tt::try_vec_grow(free_handles, free_handles.size() + 1)) free_handles.push_back(h);
    }
    o->release();
    return true;
}
bool handle_close_if(DWORD h, Obj *expected)
{
    Obj *o;
    {
        tt::SysvScopedLock l(handles_lock);
        if (!h || h >= handles.size() || handles[h] != expected) return false;
        o = handles[h];
        handles[h] = nullptr;
        if (tt::try_vec_grow(free_handles, free_handles.size() + 1)) free_handles.push_back(h);
    }
    o->release();
    return true;
}
UINT handle_close_all()
{
    std::vector<Obj *> all;
    UINT closed = 0;
    for (;;) {
        Obj *one = nullptr;
        {
            tt::SysvScopedLock l(handles_lock);
            size_t live = 0;
            for (size_t i = 1; i < handles.size(); i++) if (handles[i]) live++;
            if (live == 0) {
                handles.resize(1);
                free_handles.clear();
                break;
            }
            if (tt::try_vec_grow(all, live)) {
                for (size_t i = 1; i < handles.size(); i++) {
                    if (handles[i]) { all.push_back(handles[i]); handles[i] = nullptr; }
                }
                handles.resize(1);
                free_handles.clear();
                break;
            }
            for (size_t i = handles.size(); i-- > 1;) {
                if (handles[i]) { one = handles[i]; handles[i] = nullptr; break; }
            }
        }
        if (one) { one->release(); closed++; }
    }
    for (Obj *o : all) o->release();
    return closed + (UINT)all.size();
}

/* MsiGetLastErrorRecord: per thread (RAII so exiting threads release the Record) */
static thread_local Ptr<Record> last_error_rec;
void set_last_error_record(int code, const std::vector<ustr> &args)
{
    Ptr<Record> r(new (std::nothrow) Record(args.size() + 1));
    if (!r) { last_error_rec = Ptr<Record>(); return; }
    r->f[1] = Field::of(code);
    for (size_t i = 0; i < args.size(); i++) r->f[i + 2] = Field::of(args[i]);
    last_error_rec = std::move(r);
}

} // namespace msi

template <class T> static Ptr<T> get(DWORD h, ObjType t) { return Ptr<T>(static_cast<T *>(handle_get(h, t))); }

template <class S> static bool msi_try_resize(S &out, size_t len)
{
    if (len > out.max_size()) return false;
    if (len > out.capacity()) {
        S().swap(out);
        size_t sso2 = out.capacity() * 2, cap = len < sso2 ? sso2 : len, ac = 0, ab = 0;
        if (!tt::checked_add(cap, (size_t)1, &ac) ||
            !tt::checked_mul(ac, sizeof(typename S::value_type), &ab) ||
            !tt::try_alloc_probe(ab))
            return false;
    }
    out.resize(len);
    return true;
}

/* Fault- and OOM-safe guest string readers (returns 0 ok, -1 invalid/unreadable ptr, -2 OOM). */
static int msi_probe_wstr(const WCHAR *s, ustr &out)
{
    switch (tt_peek_cstr_u16(s, out, SIZE_MAX, false)) {
    case TT_PROBE_STR_OK: case TT_PROBE_STR_NULL: return 0;
    case TT_PROBE_STR_OOM: return -2;
    default: return -1;
    }
}

static int msi_probe_astr_to_u16(const char *s, ustr &out)
{
    out.clear();
    std::string raw;
    switch (tt_peek_cstr_u8(s, raw, SIZE_MAX, false)) {
    case TT_PROBE_STR_OK: case TT_PROBE_STR_NULL: break;
    case TT_PROBE_STR_OOM: return -2;
    default: return -1;
    }
    size_t len = raw.size();
    if (!len) return 0;
    tt::TryBuf wbuf;
    size_t pos = 0;
    while (pos < len) {
        size_t take = std::min<size_t>(0x10000000u, len - pos);
        if (pos + take < len) {
            size_t tail = tt_mb_tail(tt_acp, raw.data() + pos, take);
            if (tail > 0 && tail < take) take -= tail;
        }
        int need = tt_acp_to_utf16(raw.data() + pos, (int)take, nullptr, 0);
        if (need < 0) return -1;
        if (need > 0) {
            size_t nb = 0;
            if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &nb)) return -2;
            if (pos == 0 && take == len) {
                if (!msi_try_resize(out, (size_t)need)) return -2;
                int got = tt_acp_to_utf16(raw.data(), (int)take, (WCHAR *)out.data(), need);
                if (got < 0) { out.clear(); return -1; }
                out.resize((size_t)got);
                return 0;
            }
            WCHAR *tmp = (WCHAR *)malloc(nb);
            if (!tmp) return -2;
            int got = tt_acp_to_utf16(raw.data() + pos, (int)take, tmp, need);
            bool ok = got >= 0 && (got == 0 || wbuf.append(tmp, (size_t)got * sizeof(WCHAR)));
            free(tmp);
            if (!ok) return got < 0 ? -1 : -2;
        }
        pos += take;
    }
    size_t wlen = wbuf.size() / sizeof(WCHAR);
    if (!wlen) return 0;
    if (!msi_try_resize(out, wlen)) return -2;
    memcpy(out.data(), wbuf.data(), wlen * sizeof(WCHAR));
    return 0;
}

static bool msi_u16_to_utf8(const ustr &in, std::string &out)
{
    out.clear();
    if (in.empty()) return true;
    tt::TryBuf ubuf;
    size_t pos = 0;
    while (pos < in.size()) {
        size_t take = std::min<size_t>(0x10000000u, in.size() - pos);
        if (pos + take < in.size() && in[pos + take - 1] >= 0xD800u && in[pos + take - 1] <= 0xDBFFu) take--;
        if (!take) take = 1;
        int need = tt_utf16_to_utf8((const WCHAR *)(in.data() + pos), (int)take, nullptr, 0);
        if (need < 0) return false;
        if (need > 0) {
            if (pos == 0 && take == in.size()) {
                if (!msi_try_resize(out, (size_t)need)) return false;
                int got = tt_utf16_to_utf8((const WCHAR *)in.data(), (int)take, out.data(), need);
                if (got < 0) { out.clear(); return false; }
                out.resize((size_t)got);
                return true;
            }
            char *tmp = (char *)malloc((size_t)need);
            if (!tmp) return false;
            int got = tt_utf16_to_utf8((const WCHAR *)(in.data() + pos), (int)take, tmp, need);
            bool ok = got >= 0 && (got == 0 || ubuf.append(tmp, (size_t)got));
            free(tmp);
            if (!ok) return false;
        }
        pos += take;
    }
    if (!msi_try_resize(out, ubuf.size())) return false;
    if (ubuf.size()) memcpy(out.data(), ubuf.data(), ubuf.size());
    return true;
}

/* ------------------------------------------------------------------ handles */

static WINAPI UINT tt_MsiCloseHandle(DWORD h)
{
    if (!h) return ERROR_SUCCESS;
    return handle_close(h) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI UINT tt_MsiCloseAllHandles(void) { return handle_close_all(); }
static WINAPI DWORD tt_MsiGetLastErrorRecord(void)
{
    if (!last_error_rec) return 0;
    DWORD h = handle_new(last_error_rec.get());
    last_error_rec = Ptr<Record>();
    return h;
}

/* ------------------------------------------------------------------ databases */

static UINT open_database(const ustr &path, uintptr_t persist_raw, const ustr &persist_out, DWORD *ph)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    DWORD zero = 0;
    if (!tt_probe_poke_copy(ph, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    int mode;
    if (persist_raw < 0x10000) {
        mode = (int)(persist_raw & ~(uintptr_t)(16 | 32));   /* MSIDBOPEN_PATCHFILE */
        if (mode > 4) return ERROR_INVALID_PARAMETER;
    } else {
        mode = 1;
    }
    if (path.empty()) return ERROR_INVALID_PARAMETER;
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return 14 /* ERROR_OUTOFMEMORY */;
    UINT r = db->open(path, mode, persist_out);
    if (r) return r;
    /* MSIDBOPEN_PATCHFILE: a patch package (a new one is made as one) */
    if (persist_raw < 0x10000 && (persist_raw & 32)) {
        if (mode == 3 || mode == 4) memcpy(db->clsid, CLSID_MSI_PATCH, 16);
        else if (memcmp(db->clsid, CLSID_MSI_PATCH, 16)) return E_OPEN_FAILED;
    }
    DWORD h = handle_new(db.get());
    if (!tt_probe_poke_copy(ph, &h, sizeof h)) {
        handle_close_if(h, db.get());
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiOpenDatabaseW(const WCHAR *path, const WCHAR *persist, DWORD *ph)
{
    if (!path || !ph || !tt_mem_writable(ph, sizeof(*ph))) return ERROR_INVALID_PARAMETER;
    ustr wp, pout;
    int pr = msi_probe_wstr(path, wp);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    uintptr_t m = (uintptr_t)persist;
    if (m >= 0x10000) {
        pr = msi_probe_wstr(persist, pout);
        if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    }
    UINT r = open_database(wp, m, pout, ph);
    if (r == ERROR_SUCCESS || r == E_OPEN_FAILED || r == E_CREATE_FAILED) tt_set_last_error(0);
    return r;
}
static WINAPI UINT tt_MsiOpenDatabaseA(const char *path, const char *persist, DWORD *ph)
{
    if (!path || !ph || !tt_mem_writable(ph, sizeof(*ph))) return ERROR_INVALID_PARAMETER;
    ustr wp, pout;
    int pr = msi_probe_astr_to_u16(path, wp);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    uintptr_t m = (uintptr_t)persist;
    if (m >= 0x10000) {
        pr = msi_probe_astr_to_u16(persist, pout);
        if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    }
    UINT r = open_database(wp, m, pout, ph);
    if (r == ERROR_SUCCESS || r == E_OPEN_FAILED || r == E_CREATE_FAILED) tt_set_last_error(0);
    return r;
}
static WINAPI UINT tt_MsiDatabaseCommit(DWORD h)
{
    if (DWORD rh = remote_of(h, O_DB)) return r_db_commit(rh);
    Ptr<Database> db = get<Database>(h, O_DB);
    if (!db) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock l(db->lock);
    return db->commit();
}
static WINAPI int tt_MsiGetDatabaseState(DWORD h)
{
    if (remote_of(h, O_DB)) return -1;   /* MSIDBSTATE_ERROR over custom action RPC (Win11) */
    Ptr<Database> db = get<Database>(h, O_DB);
    if (!db || (in_custom_action() && db->pkg_props_cb)) return -1;   /* MSIDBSTATE_ERROR */
    return db->read_only ? 0 : 1;
}

/* the database of a handle that is a database or a package */
static Ptr<Database> db_of(DWORD h)
{
    Ptr<Database> db = get<Database>(h, O_DB);
    if (db) return db;
    Package *p = package_of(h);
    if (!p) return Ptr<Database>();
    Ptr<Database> r = ref(package_db(p));
    package_release(p);
    return r;
}

static UINT open_view(DWORD hdb, const ustr &q, DWORD *ph)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    DWORD zero = 0;
    if (!tt_probe_poke_copy(ph, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    if (DWORD rh = remote_of(hdb, O_DB)) return r_open_view(rh, q, ph);
    Ptr<Database> db = db_of(hdb);
    if (!db) return ERROR_INVALID_HANDLE;
    Ptr<View> v(new (std::nothrow) View());
    if (!v) return 14 /* ERROR_OUTOFMEMORY */;
    v->db = db;
    UINT r;
    {
        tt::SysvScopedLock l(db->lock);
        r = sql_prepare(db.get(), q, v->q);
    }
    if (r) return r;
    DWORD h = handle_new(v.get());
    if (!tt_probe_poke_copy(ph, &h, sizeof h)) {
        handle_close_if(h, v.get());
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiDatabaseOpenViewW(DWORD hdb, const WCHAR *q, DWORD *ph)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    if (!remote_of(hdb, O_DB) && !db_of(hdb)) return ERROR_INVALID_HANDLE;
    if (!tt_mem_writable(ph, sizeof(*ph))) return ERROR_INVALID_PARAMETER;
    if (!q) { tt_set_last_error(0); return E_BAD_QUERY_SYNTAX; }
    ustr wq;
    int pr = msi_probe_wstr(q, wq);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    return open_view(hdb, wq, ph);
}
static WINAPI UINT tt_MsiDatabaseOpenViewA(DWORD hdb, const char *q, DWORD *ph)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    if (!remote_of(hdb, O_DB) && !db_of(hdb)) return ERROR_INVALID_HANDLE;
    if (!tt_mem_writable(ph, sizeof(*ph))) return ERROR_INVALID_PARAMETER;
    if (!q) { tt_set_last_error(0); return E_BAD_QUERY_SYNTAX; }
    ustr wq;
    int pr = msi_probe_astr_to_u16(q, wq);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    return open_view(hdb, wq, ph);
}

/* ------------------------------------------------------------------ views */

static void snapshot_record_fields(const Record &src, Record &dst)
{
    tt::SysvScopedLock l(src.lock);
    dst.f = src.f;
}

static WINAPI UINT tt_MsiViewExecute(DWORD hv, DWORD hrec)
{
    if (DWORD rh = remote_of(hv, O_VIEW)) {
        Ptr<Record> params;
        if (hrec) { params = get<Record>(hrec, O_RECORD); if (!params) return ERROR_INVALID_HANDLE; }
        if (params) {
            Record copy(params->count());
            snapshot_record_fields(*params.get(), copy);
            return r_view_execute(rh, &copy);
        }
        return r_view_execute(rh, nullptr);
    }
    Ptr<View> v = get<View>(hv, O_VIEW);
    if (!v) return ERROR_INVALID_HANDLE;
    Ptr<Record> params;
    if (hrec) { params = get<Record>(hrec, O_RECORD); if (!params) return ERROR_INVALID_HANDLE; }
    std::unique_ptr<Record> pcopy;
    if (params) {
        pcopy.reset(new (std::nothrow) Record(params->count()));
        if (!pcopy) return 14 /* ERROR_OUTOFMEMORY */;
        snapshot_record_fields(*params.get(), *pcopy);
    }
    std::vector<Ptr<Record>> new_results;
    UINT r = sql_execute(v->db.get(), *v->q, pcopy.get(), &new_results);
    if (r != ERROR_SUCCESS) new_results.clear();
    {
        tt::SysvScopedLock vl(v->lock);
        v->results.swap(new_results);
        v->pos = 0;
        v->executed = r == ERROR_SUCCESS;
    }
    return r ? (UINT)E_FUNCTION_FAILED : (UINT)ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiViewFetch(DWORD hv, DWORD *phrec)
{
    if (!phrec) return ERROR_INVALID_PARAMETER;
    if (DWORD rh = remote_of(hv, O_VIEW)) {
        if (!tt_poke(phrec, (DWORD)0)) return ERROR_INVALID_PARAMETER;
        DWORD h = 0;
        UINT r = r_view_fetch(rh, &h);
        if (r == ERROR_SUCCESS && !tt_poke(phrec, h)) {
            if (h) handle_close(h);
            return ERROR_INVALID_PARAMETER;
        }
        return r;
    }
    Ptr<View> v = get<View>(hv, O_VIEW);
    if (!v) return ERROR_INVALID_HANDLE;
    if (!tt_poke(phrec, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    Ptr<Record> src;
    size_t row_pos = 0;
    {
        tt::SysvScopedLock vl(v->lock);
        if (!v->executed || !v->q || !sql_is_select(*v->q)) return E_FUNCTION_FAILED;
        if (v->pos >= v->results.size()) { v->pos = 0; return ERROR_NO_MORE_ITEMS; }
        src = v->results[v->pos++];
        row_pos = v->pos;
    }
    if (!src) return E_FUNCTION_FAILED;
    Ptr<Record> rec(new (std::nothrow) Record(src->count()));
    if (!rec) return 14 /* ERROR_OUTOFMEMORY */;
    rec->f = src->f;
    rec->row = src->row;
    rec->row_keep = src->row_keep;
    rec->table = src->table;
    rec->join_rows = src->join_rows;
    if (rec->f[0].k == Field::NUL) rec->f[0] = Field::of((int)row_pos);
    DWORD h = handle_new(rec.get());
    if (!tt_poke(phrec, h)) {
        handle_close(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiViewClose(DWORD hv)
{
    if (DWORD rh = remote_of(hv, O_VIEW)) return r_view_close(rh);
    Ptr<View> v = get<View>(hv, O_VIEW);
    if (!v) return ERROR_INVALID_HANDLE;
    std::vector<Ptr<Record>> doomed;
    {
        tt::SysvScopedLock vl(v->lock);
        doomed.swap(v->results);
        v->pos = 0;
        v->executed = false;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiViewGetColumnInfo(DWORD hv, int kind, DWORD *phrec)
{
    if (!phrec) return ERROR_INVALID_PARAMETER;
    if (DWORD rh = remote_of(hv, O_VIEW)) {
        if (!tt_poke(phrec, (DWORD)0)) return ERROR_INVALID_PARAMETER;
        if (kind != 0 && kind != 1) return ERROR_INVALID_PARAMETER;
        DWORD h = 0;
        UINT r = r_view_colinfo(rh, kind, &h);
        if (r == ERROR_SUCCESS && !tt_poke(phrec, h)) {
            if (h) handle_close(h);
            return ERROR_INVALID_PARAMETER;
        }
        return r;
    }
    Ptr<View> v = get<View>(hv, O_VIEW);
    if (!v) return ERROR_INVALID_HANDLE;
    if (!tt_poke(phrec, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    if (kind != 0 && kind != 1) return ERROR_INVALID_PARAMETER;
    std::vector<ustr> names, types;
    {
        tt::SysvScopedLock l(v->db->lock);
        if (!sql_columns(v->db.get(), *v->q, names, types)) return E_FUNCTION_FAILED;
    }
    Ptr<Record> r(new (std::nothrow) Record(names.size()));
    if (!r) return 14 /* ERROR_OUTOFMEMORY */;
    for (size_t i = 0; i < names.size(); i++) r->f[i + 1] = Field::of(kind == 0 ? names[i] : types[i]);
    DWORD h = handle_new(r.get());
    if (!tt_poke(phrec, h)) {
        handle_close(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiViewModify(DWORD hv, int mode, DWORD hrec)
{
    DWORD rh = remote_of(hv, O_VIEW);
    Ptr<View> v = get<View>(hv, O_VIEW);
    if (!v && !rh) return (mode < -1 || mode > 11) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE;
    Ptr<Record> rec = get<Record>(hrec, O_RECORD);
    if (!rec) return (mode < -1 || mode > 11) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE;
    if (mode < -1 || mode > 11) return ERROR_INVALID_DATA;
    if (rh) {
        Record copy(rec->count());
        {
            tt::SysvScopedLock rl(rec->lock);
            copy.f = rec->f;
            copy.host = rec->host;
        }
        UINT r = r_view_modify(rh, mode, &copy);
        {
            tt::SysvScopedLock rl(rec->lock);
            rec->f = std::move(copy.f);
            rec->host = copy.host;
        }
        copy.host = 0;
        return r;
    }
    tt::SysvScopedLock rl(rec->lock);
    if ((mode == 0 || mode == 2) && !rec->row && rec->join_rows.empty()) return E_FUNCTION_FAILED;   /* not a fetched record */
    return view_modify(v.get(), mode, rec.get());
}
static WINAPI int tt_MsiViewGetErrorW(DWORD hv, WCHAR *buf, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof(DWORD))) return -3;   /* MSIDBERROR_INVALIDARG */
    bool ca_rpc = ca_depth.get() > 0 || remote_client_active();
    DWORD rh = hv ? remote_of(hv, O_VIEW) : 0;
    if ((ca_rpc || rh) && *len == 0) return -1;                    /* MSIDBERROR_FUNCTIONERROR */
    if (!hv) return -3;
    if (rh) {
        ustr col;
        int e = r_view_error(rh, col);
        if (e < 0) return e;
        UINT cr = copy_out_w(col, buf, len);
        return cr == ERROR_MORE_DATA ? -2 : cr ? -3 : e;
    }
    Ptr<View> v = get<View>(hv, O_VIEW);
    if (!v) return -3;     /* MSIDBERROR_INVALIDARG */
    int err = 0;
    ustr col;
    {
        tt::SysvScopedLock l(v->db->lock);
        err = (int)v->last_error;
        if (v->last_error_col >= 0 && v->q) {
            Table *t = nullptr;
            if (sql_single_table(*v->q, &t, v->db.get()) && v->last_error_col < (int)t->cols.size())
                col = t->cols[v->last_error_col].name;
        }
    }
    UINT cr = copy_out_w(col, buf, len);
    if (cr == ERROR_MORE_DATA || cr == ERROR_SUCCESS) {
        tt::SysvScopedLock l(v->db->lock);
        v->last_error = 0;
        v->last_error_col = -1;
    }
    if (cr == ERROR_MORE_DATA) return -2;   /* MSIDBERROR_MOREDATA */
    if (cr) return -3;
    return err;
}
static WINAPI int tt_MsiViewGetErrorA(DWORD hv, char *buf, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof(DWORD))) return -3;
    bool ca_rpc = ca_depth.get() > 0 || remote_client_active();
    DWORD rh = hv ? remote_of(hv, O_VIEW) : 0;
    if ((ca_rpc || rh) && *len == 0) return -1;                    /* MSIDBERROR_FUNCTIONERROR */
    if (!hv) return -3;
    if (rh) {
        ustr col;
        int e = r_view_error(rh, col);
        if (e < 0) return e;
        UINT cr = copy_out_a(col, buf, len);
        return cr == ERROR_MORE_DATA ? -2 : cr ? -3 : e;
    }
    Ptr<View> v = get<View>(hv, O_VIEW);
    if (!v) return -3;
    int err = 0;
    ustr col;
    {
        tt::SysvScopedLock l(v->db->lock);
        err = (int)v->last_error;
        if (v->last_error_col >= 0 && v->q) {
            Table *t = nullptr;
            if (sql_single_table(*v->q, &t, v->db.get()) && v->last_error_col < (int)t->cols.size())
                col = t->cols[v->last_error_col].name;
        }
    }
    UINT cr = copy_out_a(col, buf, len);
    if (cr == ERROR_MORE_DATA || cr == ERROR_SUCCESS) {
        tt::SysvScopedLock l(v->db->lock);
        v->last_error = 0;
        v->last_error_col = -1;
    }
    if (cr == ERROR_MORE_DATA) return -2;
    if (cr) return -3;
    return err;
}

static UINT primary_keys(DWORD hdb, const ustr &table, DWORD *phrec)
{
    if (!phrec) return ERROR_INVALID_PARAMETER;
    DWORD rh = remote_of(hdb, O_DB);
    Ptr<Database> db = rh ? Ptr<Database>() : db_of(hdb);
    if (!rh && !db) return ERROR_INVALID_HANDLE;
    DWORD zero = 0;
    if (!tt_probe_poke_copy(phrec, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    if (rh) return r_primary_keys(rh, table, phrec);
    Ptr<Record> r;
    {
        tt::SysvScopedLock l(db->lock);
        /* the catalog tables are not tables of the database to it (Win11 26100: _Tables is ERROR_INVALID_TABLE) */
        Table *t = table == u"_Tables" || table == u"_Columns" ? nullptr : db->table(table);
        if (!t) return E_INVALID_TABLE;
        r = Ptr<Record>(new (std::nothrow) Record(t->nkeys()));
        if (!r) return 14 /* ERROR_OUTOFMEMORY */;
        r->f[0] = Field::of(table);
        UINT k = 1;
        for (auto &c : t->cols) if (c.type & T_KEY) r->f[k++] = Field::of(c.name);
    }
    DWORD h = handle_new(r.get());
    if (!tt_probe_poke_copy(phrec, &h, sizeof h)) {
        handle_close_if(h, r.get());
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiDatabaseGetPrimaryKeysW(DWORD hdb, const WCHAR *table, DWORD *phrec)
{
    if (!table || !phrec) return ERROR_INVALID_PARAMETER;
    if (!remote_of(hdb, O_DB) && !db_of(hdb)) return ERROR_INVALID_HANDLE;
    if (!tt_mem_writable(phrec, sizeof(*phrec))) return ERROR_INVALID_PARAMETER;
    ustr wt;
    int pr = msi_probe_wstr(table, wt);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    return primary_keys(hdb, wt, phrec);
}
static WINAPI UINT tt_MsiDatabaseGetPrimaryKeysA(DWORD hdb, const char *table, DWORD *phrec)
{
    if (!table || !phrec) return ERROR_INVALID_PARAMETER;
    if (!remote_of(hdb, O_DB) && !db_of(hdb)) return ERROR_INVALID_HANDLE;
    if (!tt_mem_writable(phrec, sizeof(*phrec))) return ERROR_INVALID_PARAMETER;
    ustr wt;
    int pr = msi_probe_astr_to_u16(table, wt);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    return primary_keys(hdb, wt, phrec);
}
/* MSICONDITION: FALSE 0, TRUE 1, NONE 2, ERROR 3 */
static int table_persistent(DWORD hdb, const ustr &table)
{
    if (DWORD rh = remote_of(hdb, O_DB)) return r_table_persistent(rh, table);
    Ptr<Database> db = db_of(hdb);
    if (!db) return 3;
    if (table == u"_Tables" || table == u"_Columns" || table == u"_Streams" || table == u"_Storages") return 2;
    tt::SysvScopedLock l(db->lock);
    Table *t = db->table(table);
    if (!t) return 2;
    return t->temporary ? 0 : 1;
}
static WINAPI int tt_MsiDatabaseIsTablePersistentW(DWORD hdb, const WCHAR *table)
{
    if (!table) return 3;
    ustr wt;
    if (msi_probe_wstr(table, wt)) return 3;
    return table_persistent(hdb, wt);
}
static WINAPI int tt_MsiDatabaseIsTablePersistentA(DWORD hdb, const char *table)
{
    if (!table) return 3;
    ustr wt;
    if (msi_probe_astr_to_u16(table, wt)) return 3;
    return table_persistent(hdb, wt);
}

/* MsiDatabaseApplyTransform: a transform file (src/msi_patch.cpp); cond: MSITRANSFORM_ERROR_* to suppress */
static WINAPI UINT tt_MsiDatabaseApplyTransformW(DWORD hdb, const WCHAR *path, int cond)
{
    if (cond & ~0x13F) return ERROR_INVALID_PARAMETER;
    Ptr<Database> db = db_of(hdb);
    if (!db || (in_custom_action() && db->pkg_props_cb)) return ERROR_INVALID_HANDLE;
    if (!path) return ERROR_INVALID_PARAMETER;
    ustr wp;
    int pr = msi_probe_wstr(path, wp);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    if (wp.empty()) return ERROR_INVALID_PARAMETER;
    return transform_apply_file(db.get(), wp, cond);
}
static WINAPI UINT tt_MsiDatabaseApplyTransformA(DWORD hdb, const char *path, int cond)
{
    if (cond & ~0x13F) return ERROR_INVALID_PARAMETER;
    Ptr<Database> db = db_of(hdb);
    if (!db || (in_custom_action() && db->pkg_props_cb)) return ERROR_INVALID_HANDLE;
    if (!path) return ERROR_INVALID_PARAMETER;
    ustr wp;
    int pr = msi_probe_astr_to_u16(path, wp);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    if (wp.empty()) return ERROR_INVALID_PARAMETER;
    return transform_apply_file(db.get(), wp, cond);
}

/* ------------------------------------------------------------------ records */

static WINAPI DWORD tt_MsiCreateRecord(UINT n)
{
    if (n > 65535) return 0;
    Ptr<Record> r(new (std::nothrow) Record(n));
    if (!r) return 0;
    return handle_new(r.get());
}
static WINAPI UINT tt_MsiRecordGetFieldCount(DWORD h)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    return r ? r->count() : (UINT)-1;
}
static WINAPI int tt_MsiRecordGetInteger(DWORD h, UINT i)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r || !r->in(i)) return NULLINT;
    tt::SysvScopedLock l(r->lock);
    return r->f[i].integer();
}
static WINAPI UINT tt_MsiRecordSetInteger(DWORD h, UINT i, int v)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    if (!r->in(i)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock l(r->lock);
    r->f[i] = Field::of(v);
    return ERROR_SUCCESS;
}
static UINT record_string(DWORD h, UINT i, ustr &s)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock l(r->lock);
    if (r->in(i) && (r->f[i].k == Field::STREAM || r->f[i].k == Field::STORAGE)) return 1804;   /* ERROR_INVALID_DATATYPE */
    s = r->str(i);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiRecordGetStringW(DWORD h, UINT i, WCHAR *buf, DWORD *len)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    ustr s;
    UINT e = record_string(h, i, s);
    if (e) return e;
    return copy_out_w(s, buf, len);
}
static WINAPI UINT tt_MsiRecordGetStringA(DWORD h, UINT i, char *buf, DWORD *len)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    ustr s;
    UINT e = record_string(h, i, s);
    if (e) return e;
    return copy_out_a(s, buf, len);
}
static UINT record_set_string(DWORD h, UINT i, ustr &&s)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    if (!r->in(i)) return ERROR_INVALID_PARAMETER;
    Field f;
    if (!s.empty()) { f.k = Field::STR; f.s = std::move(s); }
    tt::SysvScopedLock l(r->lock);
    r->f[i] = std::move(f);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiRecordSetStringW(DWORD h, UINT i, const WCHAR *s)
{
    if (!get<Record>(h, O_RECORD)) return ERROR_INVALID_HANDLE;
    ustr ws;
    if (s) {
        int pr = msi_probe_wstr(s, ws);
        if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    }
    return record_set_string(h, i, std::move(ws));
}
static WINAPI UINT tt_MsiRecordSetStringA(DWORD h, UINT i, const char *s)
{
    if (!get<Record>(h, O_RECORD)) return ERROR_INVALID_HANDLE;
    ustr ws;
    if (s) {
        int pr = msi_probe_astr_to_u16(s, ws);
        if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    }
    return record_set_string(h, i, std::move(ws));
}
static WINAPI BOOL tt_MsiRecordIsNull(DWORD h, UINT i)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r) return FALSE;
    tt::SysvScopedLock l(r->lock);
    return r->null(i);
}
static WINAPI UINT tt_MsiRecordClearData(DWORD h)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock l(r->lock);
    for (auto &f : r->f) f = Field();
    return ERROR_SUCCESS;
}
namespace msi {

struct FdBlobInfo { int fd; uint64_t size; };
static pthread_mutex_t g_fd_blobs_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const Blob *, FdBlobInfo> g_fd_blobs;

bool blob_fd_info(const Blob *b, int *fd_out, uint64_t *size_out)
{
    if (!b) return false;
    tt::SysvScopedLock l(g_fd_blobs_lock);
    auto it = g_fd_blobs.find(b);
    if (it == g_fd_blobs.end()) return false;
    if (fd_out) *fd_out = it->second.fd;
    if (size_out) *size_out = it->second.size;
    return true;
}

static size_t blob_stream_size(const Blob *b)
{
    if (!b || __atomic_load_n(&b->deleted, __ATOMIC_ACQUIRE)) return 0;
    if (!b->data.empty()) return b->data.size();
    uint64_t fsz = 0;
    return blob_fd_info(b, nullptr, &fsz) ? (size_t)fsz : 0;
}

std::shared_ptr<Blob> make_fd_blob(int fd, uint64_t fsz)
{
    Blob *raw = new (std::nothrow) Blob();
    if (!raw) return nullptr;
    auto sp = tt::try_wrap_shared<Blob>(raw, [](Blob *p) {
        int close_fd = -1;
        {
            tt::SysvScopedLock l(g_fd_blobs_lock);
            auto it = g_fd_blobs.find(p);
            if (it != g_fd_blobs.end()) {
                close_fd = it->second.fd;
                g_fd_blobs.erase(it);
            }
        }
        if (close_fd >= 0) close(close_fd);
        delete p;
    });
    if (!sp) return nullptr;
    {
        tt::SysvScopedLock l(g_fd_blobs_lock);
        if (g_fd_blobs.find(raw) == g_fd_blobs.end() && !tt::try_hash_insert_probe(g_fd_blobs))
            return nullptr;
        g_fd_blobs[raw] = FdBlobInfo{ fd, fsz };
    }
    return sp;
}

} // namespace msi

static WINAPI UINT tt_MsiRecordDataSize(DWORD h, UINT i)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r || !r->in(i)) return 0;
    tt::SysvScopedLock l(r->lock);
    const Field &f = r->f[i];
    switch (f.k) {
    case Field::INT: return sizeof(int);
    case Field::STR: return (UINT)f.s.size();
    case Field::STREAM: return (UINT)blob_stream_size(f.blob.get());
    default: return 0;
    }
}
static WINAPI UINT tt_MsiRecordReadStream(DWORD h, UINT i, char *buf, DWORD *len)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    if (!tt_mem_writable(len, sizeof(*len))) return ERROR_INVALID_PARAMETER;
    if (!r->in(i)) return ERROR_INVALID_PARAMETER;
    DWORD req = buf ? *len : 0;
    size_t probed = 0;
    std::shared_ptr<Blob> blob;
    int blob_fd = -1;
    size_t pos = 0, n = 0;
    DWORD out_len = 0;
    UINT rc = ERROR_SUCCESS;
    for (;;) {
        size_t need = 0;
        {
            tt::SysvScopedLock l(r->lock);
            Field &f = r->f[i];
            if (f.null()) { out_len = 0; rc = ERROR_SUCCESS; break; }   /* Windows: an empty field reads as nothing */
            if (f.k == Field::STORAGE) { out_len = 0; rc = E_INVALID_DATA; break; }   /* _Storages.Data is a storage, not a readable stream */
            if (f.k != Field::STREAM || !f.blob) return 1804;      /* ERROR_INVALID_DATATYPE */
            if (__atomic_load_n(&f.blob->deleted, __ATOMIC_ACQUIRE)) { out_len = 0; rc = ERROR_SUCCESS; break; }
            int bfd = -1;
            uint64_t bsz = 0;
            size_t total = f.blob->data.size();
            if (total == 0 && blob_fd_info(f.blob.get(), &bfd, &bsz)) total = (size_t)bsz;
            pos = std::min(total, f.rpos);
            if (!buf) {
                out_len = (DWORD)(total - pos);
                break;
            }
            n = std::min<size_t>(req, total - pos);
            if (n > probed) {
                need = n;
            } else {
                blob = f.blob;
                blob_fd = bfd;
                f.rpos = pos + n;
                out_len = (DWORD)n;
                break;
            }
        }
        if (!tt_mem_writable(buf, need)) return ERROR_INVALID_PARAMETER;
        probed = need;
    }
    if (buf && n) {
        if (blob_fd >= 0) {
            uint8_t sbuf[2048];
            uint8_t *hbuf = (uint8_t *)malloc(65536u);
            uint8_t *chunk = hbuf ? hbuf : sbuf;
            size_t csz = hbuf ? 65536u : sizeof(sbuf);
            size_t done = 0;
            UINT rerr = ERROR_SUCCESS;
            while (done < n) {
                size_t want = std::min(csz, n - done);
                ssize_t got = tt_pread_some(blob_fd, chunk, want, (uint64_t)pos + done);
                if (got < 0) { rerr = ERROR_INVALID_DATA; break; }
                if (got == 0) break;
                if (!tt_poke_copy(buf + done, chunk, (size_t)got)) { rerr = ERROR_INVALID_PARAMETER; break; }
                done += (size_t)got;
            }
            free(hbuf);
            if (rerr != ERROR_SUCCESS) return rerr;
            out_len = (DWORD)done;
        } else if (!tt_poke_copy(buf, blob->data.data() + pos, n)) {
            return ERROR_INVALID_PARAMETER;
        }
    }
    *len = out_len;
    return rc;
}
static UINT record_set_stream(DWORD h, UINT i, const char *upath, bool reset)
{
    Ptr<Record> r = get<Record>(h, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    if (i == 0 || !r->in(i)) return ERROR_INVALID_PARAMETER;
    if (reset) {
        tt::SysvScopedLock l(r->lock);
        if (r->f[i].k != Field::STREAM) return ERROR_INVALID_PARAMETER;
        r->f[i].rpos = 0;
        return ERROR_SUCCESS;
    }
    constexpr uint64_t INLINE_STREAM_BYTES = 64ull << 20;
    int fd = -1;
    if (upath) do { fd = open(upath, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return ERROR_FILE_NOT_FOUND;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return ERROR_INVALID_DATA; }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)UINT32_MAX) { close(fd); return 14 /* ERROR_OUTOFMEMORY */; }
    { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
    std::shared_ptr<Blob> b;
    if ((uint64_t)st.st_size > INLINE_STREAM_BYTES) {
        b = make_fd_blob(fd, (uint64_t)st.st_size);
        if (!b) { close(fd); return 14 /* ERROR_OUTOFMEMORY */; }
    } else {
        b = tt::try_make_shared<Blob>();
        if (!b) { close(fd); return 14 /* ERROR_OUTOFMEMORY */; }
        std::vector<char> buf(65536);
        ssize_t n;
        for (;;) {
            n = read(fd, buf.data(), buf.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                close(fd);
                return ERROR_INVALID_DATA;
            }
            if (n == 0) break;
            if ((uint64_t)n > INLINE_STREAM_BYTES - b->data.size()) {
                /* File grew past inline threshold while reading: switch to fd-backed streaming */
                struct stat st2{};
                if (fstat(fd, &st2) != 0 || st2.st_size < 0 || (uint64_t)st2.st_size > (uint64_t)UINT32_MAX) {
                    close(fd);
                    return 14 /* ERROR_OUTOFMEMORY */;
                }
                b = make_fd_blob(fd, (uint64_t)st2.st_size);
                if (!b) { close(fd); return 14 /* ERROR_OUTOFMEMORY */; }
                fd = -1;
                break;
            }
            b->data.insert(b->data.end(), buf.data(), buf.data() + n);
        }
        if (fd >= 0) close(fd);
    }
    Field f; f.k = Field::STREAM; f.blob = b;
    {
        tt::SysvScopedLock l(r->lock);
        r->f[i] = std::move(f);
    }
    return ERROR_SUCCESS;
}
static UINT record_set_stream_u16(DWORD h, UINT i, const ustr &wp)
{
    std::string u8p;
    if (!msi_u16_to_utf8(wp, u8p)) return 14 /* ERROR_OUTOFMEMORY */;
    char *u = tt_win_to_unix(u8p.c_str());
    UINT r = record_set_stream(h, i, u, false);
    free(u);
    return r;
}
static WINAPI UINT tt_MsiRecordSetStreamW(DWORD h, UINT i, const WCHAR *path)
{
    if (!get<Record>(h, O_RECORD)) return ERROR_INVALID_HANDLE;
    if (!path) return record_set_stream(h, i, nullptr, true);
    ustr wp;
    int pr = msi_probe_wstr(path, wp);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    return record_set_stream_u16(h, i, wp);
}
static WINAPI UINT tt_MsiRecordSetStreamA(DWORD h, UINT i, const char *path)
{
    if (!get<Record>(h, O_RECORD)) return ERROR_INVALID_HANDLE;
    if (!path) return record_set_stream(h, i, nullptr, true);
    ustr wp;
    int pr = msi_probe_astr_to_u16(path, wp);
    if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    return record_set_stream_u16(h, i, wp);
}
static WINAPI UINT tt_MsiFormatRecordW(DWORD hinst, DWORD hrec, WCHAR *buf, DWORD *len)
{
    Ptr<Record> r = get<Record>(hrec, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    Record copy(r->count());
    snapshot_record_fields(*r.get(), copy);
    if (DWORD rh = remote_of(hinst, O_PACKAGE)) {
        ustr s;
        UINT e = r_format_record(rh, &copy, s);
        if (e) return e;
        if (buf && !len) return ERROR_INVALID_PARAMETER;
        return copy_out_w(s, buf, len);
    }
    Package *p = hinst ? package_of(hinst) : nullptr;
    if (hinst && !p) return ERROR_INVALID_HANDLE;
    ustr s = format_record(p, copy);
    if (p) package_release(p);
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    return copy_out_w(s, buf, len);
}
static WINAPI UINT tt_MsiFormatRecordA(DWORD hinst, DWORD hrec, char *buf, DWORD *len)
{
    Ptr<Record> r = get<Record>(hrec, O_RECORD);
    if (!r) return ERROR_INVALID_HANDLE;
    Record copy(r->count());
    snapshot_record_fields(*r.get(), copy);
    if (DWORD rh = remote_of(hinst, O_PACKAGE)) {
        ustr s;
        UINT e = r_format_record(rh, &copy, s);
        if (e) return e;
        if (buf && !len) return ERROR_INVALID_PARAMETER;
        return copy_out_a_rpc(s, buf, len, true);
    }
    Package *p = hinst ? package_of(hinst) : nullptr;
    if (hinst && !p) return ERROR_INVALID_HANDLE;
    ustr s = format_record(p, copy);
    if (p) package_release(p);
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    return copy_out_a_rpc(s, buf, len, hinst != 0 && in_custom_action());
}

/* ------------------------------------------------------------------ summary information */

/* the type each standard property must have */
static UINT suminfo_type(UINT pid)
{
    switch (pid) {
    case 1: return 2;                              /* PID_CODEPAGE: VT_I2 */
    case 2: case 3: case 4: case 5: case 6: case 7: case 8: case 9: case 18: return 30;   /* VT_LPSTR */
    case 10: case 11: case 12: case 13: return 64;   /* PID_EDITTIME..PID_LASTSAVE_DTM: VT_FILETIME */
    case 14: case 15: case 16: case 19: return 3;    /* VT_I4 */
    default: return 0;
    }
}

static pthread_mutex_t g_suminfo_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t si_base_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const SummaryInfo *, size_t> si_base_props;

static std::shared_ptr<SummaryInfo> make_tracked_suminfo(const SummaryInfo &src)
{
    size_t base = src.props.size();
    SummaryInfo *raw = new (std::nothrow) SummaryInfo(src);
    if (!raw) return nullptr;
    auto sp = tt::try_wrap_shared<SummaryInfo>(raw, [](SummaryInfo *p) {
        {
            tt::SysvScopedLock l(si_base_mu);
            si_base_props.erase(p);
        }
        delete p;
    });
    if (!sp) return nullptr;
    {
        tt::SysvScopedLock l(si_base_mu);
        if (si_base_props.find(raw) == si_base_props.end() && !tt::try_hash_insert_probe(si_base_props))
            return nullptr;
        si_base_props[raw] = base;
    }
    return sp;
}

static UINT get_suminfo(DWORD hdb, const ustr &path, UINT updates, DWORD *ph)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    DWORD rh = remote_of(hdb, O_DB);
    Ptr<Database> db;
    if (hdb && !rh) {
        db = db_of(hdb);
        if (!db) return ERROR_INVALID_HANDLE;
    }
    DWORD zero = 0;
    if (!tt_probe_poke_copy(ph, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    if (rh) return r_suminfo(rh, updates, ph);
    Ptr<SumInfoObj> s(new (std::nothrow) SumInfoObj());
    if (!s) return 14 /* ERROR_OUTOFMEMORY */;
    s->updates = updates;
    if (hdb) {
        tt::SysvScopedLock l(db->lock);
        if (db->suminfo_unreadable) return E_INSTALL_PACKAGE_INVALID;
        if (!db->suminfo) {
            db->suminfo = tt::try_make_shared<SummaryInfo>();
            if (!db->suminfo) return 14 /* ERROR_OUTOFMEMORY */;
        }
        if (updates && !db->read_only) s->db = db;   /* (else it does not hold the file: win26100 sweep175 q1440.left.*.summary_*) */
        s->of_package = db->pkg_props_cb != nullptr;
        s->si = updates ? make_tracked_suminfo(*db->suminfo)
                        : tt::try_make_shared<SummaryInfo>(*db->suminfo);
        if (!s->si) return 14 /* ERROR_OUTOFMEMORY */;
    } else {
        if (path.empty()) return 1619 /* ERROR_INSTALL_PACKAGE_OPEN_FAILED */;
        Ptr<Database> db(new (std::nothrow) Database());
        if (!db) return 14 /* ERROR_OUTOFMEMORY */;
        UINT r = db->open(path, updates ? 1 : 0, ustr());
        if (r == E_INSTALL_PACKAGE_INVALID) {
            /* MsiGetSummaryInformation(0, path, ...) also works on raw CFB files (.mst/.msp) without _StringPool */
            std::string up = unix_path(path);
            if (!up.empty() && !db->hold(path, updates != 0) && db->stg.open(up.c_str())) {
                db->unix_path = up;
                db->read_only = (updates == 0);
                memcpy(db->clsid, db->stg.root_clsid(), 16);
                db->suminfo = tt::try_make_shared<SummaryInfo>();
                if (!db->suminfo) return 14 /* ERROR_OUTOFMEMORY */;
                for (uint32_t ci : db->stg.root_children()) {
                    if (db->stg.dir[ci].type == 2 && db->stg.dir[ci].name == u"\x0005SummaryInformation") {
                        std::vector<uint8_t> sd;
                        if (db->stg.read_stream(ci, sd) && !db->suminfo->load(sd))
                            return E_INSTALL_PACKAGE_INVALID;
                        break;
                    }
                }
                r = ERROR_SUCCESS;
            } else {
                return r;
            }
        }
        if (r) return r;
        if (updates) s->db = db;   /* (else its file is free again: everything is read) */
        s->si = make_tracked_suminfo(*db->suminfo);
        if (!s->si) return 14 /* ERROR_OUTOFMEMORY */;
        s->path = db->unix_path;
    }
    DWORD h = handle_new(s.get());
    if (!tt_probe_poke_copy(ph, &h, sizeof h)) {
        handle_close_if(h, s.get());
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetSummaryInformationW(DWORD hdb, const WCHAR *path, UINT updates, DWORD *ph)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    if (hdb && !remote_of(hdb, O_DB) && !db_of(hdb)) return ERROR_INVALID_HANDLE;
    if (!tt_mem_writable(ph, sizeof(*ph))) return ERROR_INVALID_PARAMETER;
    ustr wp;
    if (!hdb && path) {
        int pr = msi_probe_wstr(path, wp);
        if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    }
    return get_suminfo(hdb, wp, updates, ph);
}
static WINAPI UINT tt_MsiGetSummaryInformationA(DWORD hdb, const char *path, UINT updates, DWORD *ph)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    if (hdb && !remote_of(hdb, O_DB) && !db_of(hdb)) return ERROR_INVALID_HANDLE;
    if (!tt_mem_writable(ph, sizeof(*ph))) return ERROR_INVALID_PARAMETER;
    ustr wp;
    if (!hdb && path) {
        int pr = msi_probe_astr_to_u16(path, wp);
        if (pr) return pr == -2 ? 14 : ERROR_INVALID_PARAMETER;
    }
    return get_suminfo(hdb, wp, updates, ph);
}
static WINAPI UINT tt_MsiSummaryInfoGetPropertyCount(DWORD h, UINT *count)
{
    if (DWORD rh = remote_of(h, O_SUMINFO)) {
        if (!count) return 1780 /* RPC_X_NULL_REF_POINTER */;
        if (!tt_mem_writable(count, sizeof(*count))) return ERROR_INVALID_PARAMETER;
        return r_si_count(rh, count);
    }
    Ptr<SumInfoObj> s = get<SumInfoObj>(h, O_SUMINFO);
    if (!s) return ERROR_INVALID_HANDLE;
    if (!count) return (in_custom_action() && s->of_package) ? 1780 : ERROR_SUCCESS;
    if (!tt_mem_writable(count, sizeof(*count))) return ERROR_INVALID_PARAMETER;
    UINT n = 0;
    {
        tt::SysvScopedLock l(g_suminfo_mu);
        n = (UINT)s->si->props.size();
    }
    return tt_poke_copy(count, &n, sizeof n) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
struct FILETIME_ { DWORD lo, hi; };
static UINT suminfo_get(DWORD h, UINT pid, UINT *type, int *iv, FILETIME_ *ft, ustr *s, bool &is_str, bool *is_ca_out = nullptr)
{
    is_str = false;
    if (is_ca_out) *is_ca_out = false;
    if (DWORD rh = remote_of(h, O_SUMINFO)) {
        if (!type) return 1780 /* RPC_X_NULL_REF_POINTER */;
        if (!tt_mem_writable(type, sizeof(*type))) return ERROR_INVALID_PARAMETER;
        if (iv && !tt_mem_writable(iv, sizeof(*iv))) return ERROR_INVALID_PARAMETER;
        if (ft && !tt_mem_writable(ft, sizeof(*ft))) return ERROR_INVALID_PARAMETER;
        if (is_ca_out) *is_ca_out = true;
        return r_si_get(rh, pid, type, iv, (DWORD *)ft, s, is_str);
    }
    Ptr<SumInfoObj> si = get<SumInfoObj>(h, O_SUMINFO);
    if (!si) return ERROR_INVALID_HANDLE;
    bool ca = in_custom_action() && si->of_package;
    if (is_ca_out) *is_ca_out = ca;
    if (ca && !type) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (pid > 19 /* PID_SECURITY */) return E_UNKNOWN_PROPERTY;
    if (type && !tt_mem_writable(type, sizeof(*type))) return ERROR_INVALID_PARAMETER;
    UINT t = 0;
    int ival = 0;
    FILETIME_ ftval = { 0, 0 };
    {
        tt::SysvScopedLock l(g_suminfo_mu);
        auto it = si->si->props.find(pid);
        t = it == si->si->props.end() ? 0 : it->second.type;
        if (t == 2 || t == 3 || t == 19) ival = it->second.i;
        else if (t == 64) { ftval.lo = (DWORD)it->second.ft; ftval.hi = (DWORD)(it->second.ft >> 32); }
        else if (t == 30) {
            is_str = true;
            UINT want = suminfo_type(pid);
            *s = (want && want != 30) ? ustr() : si->si->str(pid);
        }
    }
    if (type && !tt_poke_copy(type, &t, sizeof t)) return ERROR_INVALID_PARAMETER;
    if (t == 2 || t == 3 || t == 19) {
        if (iv && !tt_poke_copy(iv, &ival, sizeof ival)) return ERROR_INVALID_PARAMETER;
    } else if (t == 64) {
        if (ft && !tt_poke_copy(ft, &ftval, sizeof ftval)) return ERROR_INVALID_PARAMETER;
    }
    if (ca && iv && !(t == 2 || t == 3 || t == 19)) {
        int z = 0;
        if (!tt_poke_copy(iv, &z, sizeof z)) return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSummaryInfoGetPropertyW(DWORD h, UINT pid, UINT *type, int *iv, FILETIME_ *ft, WCHAR *buf, DWORD *len)
{
    ustr s; bool str;
    UINT r = suminfo_get(h, pid, type, iv, ft, &s, str);
    if (r || !str) return r;
    return copy_out_w(s, buf, len);
}
static WINAPI UINT tt_MsiSummaryInfoGetPropertyA(DWORD h, UINT pid, UINT *type, int *iv, FILETIME_ *ft, char *buf, DWORD *len)
{
    ustr s; bool str, ca = false;
    UINT r = suminfo_get(h, pid, type, iv, ft, &s, str, &ca);
    if (r || !str) return r;
    return copy_out_a_rpc(s, buf, len, ca);
}
static UINT stage_guest_suminfo_bytes(const void *src, size_t nbytes, tt::TryBuf &out)
{
    uint8_t chunk[2048];
    size_t done = 0;
    while (done < nbytes) {
        size_t take = std::min(sizeof(chunk), nbytes - done);
        if (!tt_peek_copy(chunk, (const uint8_t *)src + done, take)) return ERROR_INVALID_PARAMETER;
        if (!out.append(chunk, take)) return 14 /* ERROR_OUTOFMEMORY */;
        done += take;
    }
    return ERROR_SUCCESS;
}
static bool encode_suminfo_w_to_buf(const char16_t *w, size_t wlen, UINT cp, tt::TryBuf &out)
{
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    w2m_t w2m = nullptr;
    size_t pos = 0;
    char tmp[2048];
    while (pos < wlen) {
        size_t take = std::min<size_t>(1024u, wlen - pos);
        /* Avoid splitting a UTF-16 surrogate pair across chunk boundary */
        if (pos + take < wlen && w[pos + take - 1] >= 0xD800u && w[pos + take - 1] <= 0xDBFFu) take--;
        if (!take) take = 1;
        bool ascii = true;
        for (size_t i = 0; i < take; i++) {
            if (w[pos + i] >= 0x80u) { ascii = false; break; }
            tmp[i] = (char)w[pos + i];
        }
        if (ascii) {
            if (!out.append(tmp, take)) return false;
        } else {
            if (!w2m) w2m = api<w2m_t>("kernel32", "WideCharToMultiByte");
            int n = w2m ? w2m(cp, 0, (const WCHAR *)(w + pos), (int)take, nullptr, 0, nullptr, nullptr) : 0;
            if (n > 0) {
                if ((size_t)n <= sizeof(tmp)) {
                    w2m(cp, 0, (const WCHAR *)(w + pos), (int)take, tmp, n, nullptr, nullptr);
                    if (!out.append(tmp, (size_t)n)) return false;
                } else {
                    char *dyn = (char *)malloc((size_t)n);
                    if (!dyn) return false;
                    w2m(cp, 0, (const WCHAR *)(w + pos), (int)take, dyn, n, nullptr, nullptr);
                    bool ok = out.append(dyn, (size_t)n);
                    free(dyn);
                    if (!ok) return false;
                }
            }
        }
        pos += take;
    }
    return true;
}
static bool encode_suminfo_a_to_buf(const char *s, size_t n, UINT cp, tt::TryBuf &out)
{
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    m2w_t m2w = api<m2w_t>("kernel32", "MultiByteToWideChar");
    UINT acp = tt_acp;
    WCHAR wtmp[1024];
    size_t pos = 0;
    while (pos < n) {
        size_t take = std::min<size_t>(512u, n - pos);
        if (pos + take < n) {
            size_t tail = tt_mb_tail(acp, s + pos, take);
            if (tail > 0 && tail < take) take -= tail;
        }
        int wn = m2w ? m2w(0 /* CP_ACP */, 0, s + pos, (int)take, nullptr, 0) : 0;
        if (wn > 0) {
            if ((size_t)wn <= 1024u) {
                m2w(0, 0, s + pos, (int)take, wtmp, wn);
                if (!encode_suminfo_w_to_buf((const char16_t *)wtmp, (size_t)wn, cp, out)) return false;
            } else {
                WCHAR *dyn = (WCHAR *)malloc((size_t)wn * sizeof(WCHAR));
                if (!dyn) return false;
                m2w(0, 0, s + pos, (int)take, dyn, wn);
                bool ok = encode_suminfo_w_to_buf((const char16_t *)dyn, (size_t)wn, cp, out);
                free(dyn);
                if (!ok) return false;
            }
        }
        pos += take;
    }
    return true;
}
static UINT suminfo_set(DWORD h, UINT pid, UINT type, int iv, const FILETIME_ *ft,
                        const tt::TryBuf *raw_str, bool is_wide)
{
    if (remote_of(h, O_SUMINFO)) return E_FUNCTION_FAILED;
    Ptr<SumInfoObj> si = get<SumInfoObj>(h, O_SUMINFO);
    if (!si) return ERROR_INVALID_HANDLE;
    if (in_custom_action() && si->of_package) return E_FUNCTION_FAILED;
    {
        tt::SysvScopedLock sl(g_suminfo_mu);
        if (!si->updates) return E_FUNCTION_FAILED;
    }
    if (pid == 0) return E_DATATYPE_MISMATCH;
    if (type == 0 /* VT_EMPTY */) return E_FUNCTION_FAILED;   /* Win11 26100 (not a type mismatch) */
    UINT want = suminfo_type(pid);
    if (!want) return E_UNKNOWN_PROPERTY;
    if (type == 0x1E /* VT_LPSTR */ && want == 30) {}
    else if (type != want) return E_DATATYPE_MISMATCH;
    FILETIME_ ft_val = { 0, 0 };
    if (want == 64 && (!ft || !tt_peek_copy(&ft_val, ft, sizeof ft_val))) return ERROR_INVALID_PARAMETER;
    if (want == 30 && !raw_str) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock sl(g_suminfo_mu);
    if (!si->updates) return E_FUNCTION_FAILED;
    if (!si->si->props.count(pid)) {
        size_t base = 0;
        {
            tt::SysvScopedLock l(si_base_mu);
            auto it = si_base_props.find(si->si.get());
            if (it != si_base_props.end()) base = it->second;
        }
        if (si->si->props.size() >= base && si->si->props.size() - base >= (size_t)si->updates)
            return E_FUNCTION_FAILED;
    }
    SummaryInfo::Prop p;
    p.type = want;
    if (want == 2 || want == 3) p.i = want == 2 ? (int16_t)iv : iv;
    else if (want == 64) p.ft = ft_val.lo | (uint64_t)ft_val.hi << 32;
    else {
        auto cp_it = si->si->props.find(1);
        UINT cp = cp_it != si->si->props.end() ? (UINT)(uint16_t)cp_it->second.i : 0;
        tt::TryBuf enc;
        const char *src_p = nullptr;
        size_t src_n = 0;
        if (is_wide) {
            if (!encode_suminfo_w_to_buf((const char16_t *)raw_str->data(), raw_str->size() / sizeof(WCHAR), cp, enc))
                return 14 /* ERROR_OUTOFMEMORY */;
            src_p = enc.data();
            src_n = enc.size();
        } else {
            bool ascii = true;
            for (size_t i = 0; i < raw_str->size(); i++) {
                if ((unsigned char)raw_str->data()[i] >= 0x80u) { ascii = false; break; }
            }
            if (ascii || cp == 0) {
                src_p = raw_str->data();
                src_n = raw_str->size();
            } else {
                if (!encode_suminfo_a_to_buf(raw_str->data(), raw_str->size(), cp, enc))
                    return 14 /* ERROR_OUTOFMEMORY */;
                src_p = enc.data();
                src_n = enc.size();
            }
        }
        /* [MS-OLEPS] VT_LPSTR count includes NUL and is a 32-bit DWORD */
        if (src_n >= (size_t)UINT32_MAX) return 14 /* ERROR_OUTOFMEMORY */;
        if (src_n) {
            if (!msi_try_resize(p.s, src_n)) return 14 /* ERROR_OUTOFMEMORY */;
            memcpy(p.s.data(), src_p, src_n);
        }
    }
    auto it_p = si->si->props.find(pid);
    if (it_p != si->si->props.end()) {
        it_p->second = std::move(p);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(si->si->props)::value_type) + 64u))
            return 14 /* ERROR_OUTOFMEMORY */;
        si->si->props.emplace(pid, std::move(p));
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSummaryInfoSetPropertyW(DWORD h, UINT pid, UINT type, int iv, FILETIME_ *ft, const WCHAR *s)
{
    if (!remote_of(h, O_SUMINFO) && !get<SumInfoObj>(h, O_SUMINFO)) return ERROR_INVALID_HANDLE;
    tt::TryBuf raw;
    if (s && type == 30) {
        size_t len = 0, bytes = 0;
        if (!tt_peek_len(s, &len) || !tt::checked_mul(len, sizeof(WCHAR), &bytes))
            return ERROR_INVALID_PARAMETER;
        UINT sr = stage_guest_suminfo_bytes(s, bytes, raw);
        if (sr != ERROR_SUCCESS) return sr;
    }
    return suminfo_set(h, pid, type, iv, ft, (s && type == 30) ? &raw : nullptr, true);
}
static WINAPI UINT tt_MsiSummaryInfoSetPropertyA(DWORD h, UINT pid, UINT type, int iv, FILETIME_ *ft, const char *s)
{
    if (!remote_of(h, O_SUMINFO) && !get<SumInfoObj>(h, O_SUMINFO)) return ERROR_INVALID_HANDLE;
    tt::TryBuf raw;
    if (s && type == 30) {
        size_t len = 0;
        if (!tt_peek_len(s, &len)) return ERROR_INVALID_PARAMETER;
        UINT sr = stage_guest_suminfo_bytes(s, len, raw);
        if (sr != ERROR_SUCCESS) return sr;
    }
    return suminfo_set(h, pid, type, iv, ft, (s && type == 30) ? &raw : nullptr, false);
}
static WINAPI UINT tt_MsiSummaryInfoPersist(DWORD h)
{
    if (DWORD rh = remote_of(h, O_SUMINFO)) return r_si_persist(rh);
    Ptr<SumInfoObj> si = get<SumInfoObj>(h, O_SUMINFO);
    if (!si) return ERROR_INVALID_HANDLE;
    Ptr<Database> db;
    std::shared_ptr<SummaryInfo> snap;
    {
        tt::SysvScopedLock sl(g_suminfo_mu);
        db = si->db;
        if (!db) return E_FUNCTION_FAILED;   /* opened to read, already persisted, or the database is read-only */
        snap = tt::try_make_shared<SummaryInfo>(*si->si);
    }
    if (!snap) return 14 /* ERROR_OUTOFMEMORY */;
    UINT r = ERROR_SUCCESS;
    {
        tt::SysvScopedLock l(db->lock);
        db->suminfo = std::move(snap);
        db->suminfo_unreadable = db->suminfo->props.empty();
        db->dirty = true;
        if (!si->path.empty()) {
            /* preserve all existing CFB streams, substorages, and root CLSID (e.g. .mst transforms) */
            const ustr sum_name = u"\x0005SummaryInformation";
            std::vector<std::pair<ustr, std::vector<uint8_t>>> out;
            std::vector<SubStorageSpec> subs;
            if (!db->stg.dir.empty()) {
                for (uint32_t i : db->stg.root_children()) {
                    if (i >= db->stg.dir.size()) continue;
                    const auto &e = db->stg.dir[i];
                    if (e.type == 2) {
                        if (e.name == sum_name) continue;
                        std::vector<uint8_t> d;
                        if (!db->stg.read_stream(i, d)) return E_FUNCTION_FAILED;
                        ustr nm;
                        if (!tt::try_str_reserve(nm, e.name.size()) || !tt::try_vec_grow(out, out.size() + 1))
                            return 14 /* ERROR_OUTOFMEMORY */;
                        nm = e.name;
                        out.push_back({ std::move(nm), std::move(d) });
                    } else if (e.type == 1) {
                        ustr nm;
                        if (!tt::try_str_reserve(nm, e.name.size()) || !tt::try_vec_grow(subs, subs.size() + 1))
                            return 14 /* ERROR_OUTOFMEMORY */;
                        nm = e.name;
                        subs.push_back({ std::move(nm), &db->stg, i });
                    }
                }
            }
            if (db->suminfo && !db->suminfo->props.empty()) {
                ustr snm;
                if (!tt::try_str_reserve(snm, sum_name.size()) || !tt::try_vec_grow(out, out.size() + 1))
                    return 14 /* ERROR_OUTOFMEMORY */;
                snm = sum_name;
                out.push_back({ std::move(snm), db->suminfo->save() });
            }
            std::vector<std::pair<ustr, const std::vector<uint8_t> *>> list;
            if (!tt::try_vec_grow(list, out.size())) return 14 /* ERROR_OUTOFMEMORY */;
            for (auto &o : out) {
                ustr lnm;
                if (!tt::try_str_reserve(lnm, o.first.size())) return 14 /* ERROR_OUTOFMEMORY */;
                lnm = o.first;
                list.push_back({ std::move(lnm), &o.second });
            }
            const uint8_t *clsid = db->stg.dir.empty() ? db->clsid : db->stg.root_clsid();
            cfb::VecBacking img;
            r = storage_image(img, list, clsid, subs.empty() ? nullptr : &subs) && db->save(img) ? ERROR_SUCCESS : E_FUNCTION_FAILED;
        } else if (db->mode == 2 || db->mode == 4) {
            r = db->commit();   /* DIRECT/CREATEDIRECT: write now */
        }
    }
    if (r == ERROR_SUCCESS) {
        /* Win11 26100: persist flushes, clears the handle's in-memory properties, and seals it against further set/persist */
        Ptr<Database> old_db;
        {
            tt::SysvScopedLock sl(g_suminfo_mu);
            si->si->props.clear();
            si->updates = 0;
            old_db = std::move(si->db);
            tt::SysvScopedLock bl(si_base_mu);
            auto it = si_base_props.find(si->si.get());
            if (it != si_base_props.end()) it->second = 0;
        }
    }
    return r;
}

TT_EXPORTS("msi", msi_db,
    TT_X(MsiCloseHandle), TT_X(MsiCloseAllHandles), TT_X(MsiGetLastErrorRecord),
    TT_X(MsiOpenDatabaseW), TT_X(MsiOpenDatabaseA), TT_X(MsiDatabaseCommit), TT_X(MsiGetDatabaseState),
    TT_X(MsiDatabaseOpenViewW), TT_X(MsiDatabaseOpenViewA), TT_X(MsiViewExecute), TT_X(MsiViewFetch), TT_X(MsiViewClose),
    TT_X(MsiViewGetColumnInfo), TT_X(MsiViewModify), TT_X(MsiViewGetErrorW), TT_X(MsiViewGetErrorA),
    TT_X(MsiDatabaseGetPrimaryKeysW), TT_X(MsiDatabaseGetPrimaryKeysA), TT_X(MsiDatabaseIsTablePersistentW), TT_X(MsiDatabaseIsTablePersistentA),
    TT_X(MsiDatabaseApplyTransformW), TT_X(MsiDatabaseApplyTransformA),
    TT_X(MsiCreateRecord), TT_X(MsiRecordGetFieldCount), TT_X(MsiRecordGetInteger), TT_X(MsiRecordSetInteger),
    TT_X(MsiRecordGetStringW), TT_X(MsiRecordGetStringA), TT_X(MsiRecordSetStringW), TT_X(MsiRecordSetStringA),
    TT_X(MsiRecordIsNull), TT_X(MsiRecordClearData), TT_X(MsiRecordDataSize), TT_X(MsiRecordReadStream),
    TT_X(MsiRecordSetStreamW), TT_X(MsiRecordSetStreamA), TT_X(MsiFormatRecordW), TT_X(MsiFormatRecordA),
    TT_X(MsiGetSummaryInformationW), TT_X(MsiGetSummaryInformationA), TT_X(MsiSummaryInfoGetPropertyCount),
    TT_X(MsiSummaryInfoGetPropertyW), TT_X(MsiSummaryInfoGetPropertyA), TT_X(MsiSummaryInfoSetPropertyW), TT_X(MsiSummaryInfoSetPropertyA),
    TT_X(MsiSummaryInfoPersist))
