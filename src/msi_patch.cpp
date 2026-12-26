/*
 * Windows Installer transforms (.mst) and patches (.msp).
 *
 * A transform is a compound file (or a substorage of a package or patch) with the table changes in
 * the database's own encoding: its string pool, and one stream per changed table with row records
 * (a 16-bit mask, then the fields: a mask with bit 0 set holds the first mask >> 8 columns of a new
 * or replaced row; otherwise the keys and the columns whose bit is set update a row; mask 0 deletes
 * the row), _Tables and _Columns for new tables and columns, binary fields as streams named
 * Table.key. Its summary information says which databases it applies to (validation flags and
 * product codes/versions) and which error conditions are expected.
 *
 * A patch is a compound file with its own database (MsiPatchMetadata, MsiPatchSequence), cabinet
 * streams and transform substorages listed in its summary information (LastAuthor ":T;:#T"); the
 * Template lists the target product codes, the RevisionNumber the patch code and the codes it
 * obsoletes. Applying it applies its transforms to the product's database (in memory: the cached
 * package stays as installed) and adds its media: a new Media row whose cabinet is a stream of the
 * patch. The file sequence numbers of the patch's files are renumbered after those already in the
 * database, so several patches built from the same base can be applied together.
 * Binary-delta patches (Patch table rows: PA19/PA30 deltas against the installed files) are not
 * supported.
 */
#include "msi.h"
#include "util/endian.h"
#include <algorithm>
#include <new>
#include <set>
#include <stdlib.h>
#include <sys/stat.h>

namespace msi {

template <class T>
struct MsiPatchCtrlAlloc {
    using value_type = T;
    void *buf = nullptr;
    MsiPatchCtrlAlloc() noexcept = default;
    explicit MsiPatchCtrlAlloc(void *p) noexcept : buf(p) {}
    template <class U>
    MsiPatchCtrlAlloc(const MsiPatchCtrlAlloc<U> &o) noexcept : buf(o.buf) {}
    T *allocate(size_t n) noexcept {
        static_assert(sizeof(T) <= 64 && alignof(T) <= 8, "shared_ptr control block exceeds 64B");
        (void)n;
        return static_cast<T *>(buf);
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const MsiPatchCtrlAlloc<U> &o) const noexcept { return buf == o.buf; }
    template <class U> bool operator!=(const MsiPatchCtrlAlloc<U> &o) const noexcept { return buf != o.buf; }
};

template <class T, class... Args>
static std::shared_ptr<T> patch_make_shared(Args &&...args)
{
    T *raw = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!raw) return {};
    void *cb = malloc(64);
    if (!cb) { delete raw; return {}; }
    return std::shared_ptr<T>(raw, std::default_delete<T>{}, MsiPatchCtrlAlloc<T>(cb));
}

static inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
static ustr S(const char *s) { return ustr(s, s + strlen(s)); }

std::vector<ustr> split_semicolons(const ustr &s)
{
    std::vector<ustr> out;
    size_t a = 0;
    while (a <= s.size()) {
        size_t b = s.find(u';', a);
        if (b == ustr::npos) b = s.size();
        ustr x = s.substr(a, b - a);
        while (!x.empty() && x[0] == u' ') x.erase(0, 1);
        while (!x.empty() && x.back() == u' ') x.pop_back();
        if (!x.empty()) out.push_back(x);
        a = b + 1;
    }
    return out;
}

/* dotted versions, missing parts are 0 */
static void version_parts(const ustr &v, unsigned out[4])
{
    out[0] = out[1] = out[2] = out[3] = 0;
    std::string s = u8(v);
    sscanf(s.c_str(), "%u.%u.%u.%u", &out[0], &out[1], &out[2], &out[3]);
}
bool version_less(const ustr &a, const ustr &b)
{
    unsigned x[4], y[4];
    version_parts(a, x); version_parts(b, y);
    return std::lexicographical_compare(x, x + 4, y, y + 4);
}

namespace {

/* the streams directly below one storage of a compound file: tables (0x4840 names) and the others */
struct StgStreams { std::map<ustr, uint32_t> tables, streams; };
StgStreams scan(const Storage &stg, uint32_t idx)
{
    StgStreams r;
    for (uint32_t i : stg.children(idx)) {
        const Storage::Entry &e = stg.dir[i];
        if (e.type != 2) continue;
        if (!e.name.empty() && e.name[0] == 0x4840) r.tables[stream_decode(e.name.substr(1))] = i;
        else r.streams[stream_decode(e.name)] = i;
    }
    return r;
}
int find_substorage(const Storage &stg, const ustr &name)
{
    for (uint32_t i : stg.children(0)) if (stg.dir[i].type == 1 && stg.dir[i].name == name) return (int)i;
    return -1;
}
bool read_suminfo(const Storage &stg, const StgStreams &ss, SummaryInfo &si)
{
    auto it = ss.streams.find(u"\005SummaryInformation");
    std::vector<uint8_t> d;
    return it != ss.streams.end() && stg.read_stream(it->second, d) && si.load(d);
}
ustr db_property(Database *db, const char *name)
{
    if (!db->has_table(u"Property")) return ustr();
    Ptr<Record> prm(new (std::nothrow) Record(1));
    if (!prm) return ustr();
    prm->f[1] = Field::of(S(name));
    std::vector<Ptr<Record>> rows;
    if (db->run_locked(u"SELECT `Value` FROM `Property` WHERE `Property` = ?", prm.get(), &rows) || rows.empty()) return ustr();
    return rows[0]->str(1);
}

/* what a patch's transforms changed (for its media) */
struct XformTrack {
    std::map<ustr, int> file_seq;     /* File keys whose Sequence was set: the transform's value */
    bool patch_rows = false;          /* rows for the Patch table (binary deltas) */
    std::map<int, int> disk_map;      /* media of this patch whose DiskId was taken: the patch's -> the new one */
    std::set<ustr> added_features;    /* Feature rows inserted by this patch */
};

} // namespace

/* a removed patch's transforms read without applying them (src/msi.h PatchRevert) */
struct DryScan {
    std::set<ustr> changed_files;                                   /* File rows it updated or replaced */
    std::vector<std::pair<ustr, std::vector<Field>>> added;         /* File/Component rows it added: (table, row) */
};

namespace {

size_t col_width(int type, size_t ref)
{
    if (is_binary(type)) return 2;
    if (is_string(type)) return ref;
    return (type & 0xFF) <= 2 ? 2 : 4;
}

} // namespace

/* MSITRANSFORM_ERROR_*: the conditions met that cond does not suppress make the transform fail
 * (after it is applied, as far as it goes) */
enum { XE_ADDEXISTINGROW = 1, XE_DELMISSINGROW = 2, XE_ADDEXISTINGTABLE = 4, XE_DELMISSINGTABLE = 8, XE_UPDATEMISSINGROW = 0x10,
       XE_CHANGECODEPAGE = 0x20, XE_VIEWTRANSFORM = 0x100 };

/* the transform's structure is broken (not an error condition): the whole transform fails */
static UINT malformed(std::string &why, const std::string &what) { why = what; return E_INSTALL_TRANSFORM_FAILURE; }

static UINT transform_apply(Database *db, const Storage &stg, uint32_t sidx, int cond, XformTrack *tr, std::string &why, bool strict = true,
                            DryScan *dry = nullptr)
{
    StgStreams ss = scan(stg, sidx);
    std::vector<ustr> pool;
    bool long_refs = false;
    UINT cp = 0;
    {
        auto ip = ss.tables.find(u"_StringPool"), id = ss.tables.find(u"_StringData");
        std::vector<uint8_t> p, d;
        if (ip == ss.tables.end() || id == ss.tables.end() || !stg.read_stream(ip->second, p) || !stg.read_stream(id->second, d) ||
            !string_pool_decode(p, d, pool, long_refs, cp)) { why = "no string pool"; return E_INSTALL_TRANSFORM_FAILURE; }
    }
    size_t ref = long_refs ? 3 : 2;
    int met = 0;
    if (cp && db->codepage && cp != db->codepage) met |= XE_CHANGECODEPAGE;
    std::vector<ustr> order;
    for (const char16_t *n : { u"_Tables", u"_Columns" }) if (ss.tables.count(n)) order.push_back(n);
    for (auto &kv : ss.tables)
        if (kv.first != u"_Tables" && kv.first != u"_Columns" && kv.first != u"_StringPool" && kv.first != u"_StringData") order.push_back(kv.first);
    for (const ustr &name : order) {
        std::vector<uint8_t> d;
        if (!stg.read_stream(ss.tables[name], d)) { why = "unreadable table stream " + u8(name); return E_INSTALL_TRANSFORM_FAILURE; }
        /* rows for the Patch table are binary deltas, whether or not the table exists in the target */
        if (tr && name == u"Patch" && !d.empty()) tr->patch_rows = true;
        if (dry && (name == u"_Tables" || name == u"_Columns")) continue;
        bool is_tables = name == u"_Tables", is_columns = name == u"_Columns";
        std::vector<Column> cols;
        std::vector<size_t> at;     /* transform column -> table column */
        Table *t = nullptr;
        if (is_tables) cols = { { u"Name", T_VALID | T_STRING | T_KEY | 64 } };
        else if (is_columns) cols = { { u"Table", T_VALID | T_STRING | T_KEY | 64 }, { u"Number", T_VALID | T_KEY | 2 }, { u"Name", T_VALID | T_STRING | 64 }, { u"Type", T_VALID | 2 } };
        else {
            t = db->table(name);
            if (!t || t->temporary) {
                if (dry) continue;
                /* rows for a table the database does not have: their size is unknown, they are skipped */
                met |= XE_UPDATEMISSINGROW;
                continue;
            }
            for (size_t c = 0; c < t->cols.size(); c++) if (!(t->cols[c].type & T_TEMPORARY)) { cols.push_back(t->cols[c]); at.push_back(c); }
        }
        int seq_col = -1, key_col = -1, disk_col = -1;
        if (name == u"File") for (size_t c = 0; c < cols.size(); c++) { if (cols[c].name == u"Sequence") seq_col = (int)c; if (cols[c].name == u"File") key_col = (int)c; }
        if (name == u"Media") for (size_t c = 0; c < cols.size(); c++) if (cols[c].name == u"DiskId") disk_col = (int)c;
        int media_col = -1;
        if (name == u"PatchPackage") for (size_t c = 0; c < cols.size(); c++) if (cols[c].name == u"Media_") media_col = (int)c;
        /* Bug: a broken record ended only its table, the rest of the transform was applied and it
         * reported success (and a Patch stream that did not parse slipped past the delta check). */
        size_t n = 0;
        std::unordered_set<const Row *> deleted;
        struct Compact {
            Table *t; std::unordered_set<const Row *> &deleted;
            ~Compact()
            {
                if (t && !deleted.empty())
                    t->rows.erase(std::remove_if(t->rows.begin(), t->rows.end(),
                                                 [&](const std::shared_ptr<Row> &r) { return deleted.count(r.get()) != 0; }),
                                  t->rows.end());
            }
        } compact{ t, deleted };
        for (; n + 2 <= d.size();) {
            uint32_t mask = rd16(&d[n]);
            size_t ncols = (mask & 1) ? (mask >> 8) : cols.size();
            if (ncols > cols.size()) return malformed(why, "a record with more columns than " + u8(name) + " has");
            std::vector<bool> present(cols.size());
            size_t sz = 2;
            for (size_t i = 0; i < ncols; i++) {
                present[i] = (mask & 1) || (cols[i].type & T_KEY) || (i < 16 && ((mask >> i) & 1));
                if (present[i]) sz += col_width(cols[i].type, ref);
            }
            if (sz > d.size() - n) return malformed(why, "a truncated record in " + u8(name));
            std::vector<Field> rec(cols.size());
            std::vector<std::pair<ustr, std::shared_ptr<Blob>>> blobs;
            size_t off = n + 2;
            for (size_t i = 0; i < ncols; i++) {
                if (!present[i]) continue;
                int type = cols[i].type;
                const uint8_t *p = &d[off];
                off += col_width(type, ref);
                if (is_binary(type)) {
                    /* the data is a stream of the transform named after the row's keys (they come first) */
                    ustr sn = name;
                    for (size_t k = 0; k < cols.size(); k++) if (cols[k].type & T_KEY) { sn += u'.'; sn += rec[k].str(); }
                    auto it = ss.streams.find(sn);
                    if (it != ss.streams.end()) {
                        auto b = patch_make_shared<Blob>();
                        if (!b) return ERROR_NOT_ENOUGH_MEMORY;
                        if (stg.read_stream(it->second, b->data)) { rec[i] = Field::of(sn); blobs.push_back({ sn, b }); }
                    }
                } else if (is_string(type)) {
                    uint32_t v = p[0] | p[1] << 8 | (ref == 3 ? p[2] << 16 : 0);
                    if (v >= pool.size()) return malformed(why, "a string id outside the string pool in " + u8(name));
                    if (v) rec[i] = Field::of(pool[v]);
                } else if (col_width(type, ref) == 2) {
                    uint32_t v = rd16(p);
                    if (v) rec[i] = Field::of((int)v - 0x8000);
                } else {
                    uint32_t v = rd32(p);
                    if (v) rec[i] = Field::of((int)(v ^ 0x80000000u));
                }
            }
            n += sz;
            if (is_tables) {
                ustr tn = rec[0].str();
                /* the system tables always exist: adding one put it in table_order (endless _Columns recursion) */
                bool exists = Database::system_table(tn) || db->tables.count(tn) || db->columns.count(tn);
                if (!mask) {
                    if (!exists) { met |= XE_DELMISSINGTABLE; continue; }
                    db->tables.erase(tn); db->columns.erase(tn); db->tstream_index.erase(tn);
                    db->table_order.erase(std::remove(db->table_order.begin(), db->table_order.end(), tn), db->table_order.end());
                } else if (exists) met |= XE_ADDEXISTINGTABLE;
                else if (!tn.empty()) {
                    std::unique_ptr<Table> nt(new (std::nothrow) Table());
                    if (!nt) return ERROR_NOT_ENOUGH_MEMORY;
                    nt->name = tn;
                    db->columns[tn] = {};
                    db->tables[tn] = std::move(nt);
                    db->table_order.push_back(tn);
                }
                continue;
            }
            if (is_columns) {
                ustr tn = rec[0].str();
                Table *x = db->table(tn);
                std::vector<size_t> pers;
                if (x) for (size_t c = 0; c < x->cols.size(); c++) if (!(x->cols[c].type & T_TEMPORARY)) pers.push_back(c);
                /* columns without numbers (as PatchWiz writes them): by name, an existing column (the second patch
                 * that adds PatchPackage), else after the last one. Bug: they were always appended, so a table two
                 * patches add got its columns twice. */
                if (rec[1].null()) {
                    size_t k = 0;
                    while (k < pers.size() && x->cols[pers[k]].name != rec[2].str()) k++;
                    rec[1] = Field::of((int)k + 1);
                }
                if (!mask) continue;    /* columns are not removed */
                if (!x || x->temporary) { met |= XE_UPDATEMISSINGROW; continue; }
                int num = rec[1].integer(), type = rec[3].integer();
                /* Bug: a row for an existing column with another name or type redefined it in place (the rows kept
                 * their old fields), and unnumbered columns for an existing table overwrote its first ones */
                if (type == NULLINT || (type & (T_TEMPORARY | T_UNKNOWN)) || rec[2].str().empty())
                    return malformed(why, "column " + u8(rec[2].str()) + " of " + u8(tn) + " has an invalid type");
                if (num >= 1 && (size_t)num <= pers.size()) {
                    const Column &ex = x->cols[pers[num - 1]];
                    if (ex.name != rec[2].str() || ex.type != type)
                        return malformed(why, "column " + std::to_string(num) + " of " + u8(tn) + " redefined");
                    met |= XE_ADDEXISTINGROW;
                    continue;
                } else if (num >= 1 && (size_t)num == pers.size() + 1) {
                    /* after the persistent columns (temporary ones stay last) */
                    size_t pos = pers.empty() ? 0 : pers.back() + 1;
                    x->cols.insert(x->cols.begin() + pos, Column{ rec[2].str(), rec[3].integer() });
                    for (auto &r : x->rows) r->v.insert(r->v.begin() + pos, Field());
                    x->invalidate_index();
                } else return malformed(why, "column " + u8(rec[2].str()) + " of " + u8(tn) + " out of order");
                std::vector<Column> pc;
                for (auto &c : x->cols) if (!(c.type & T_TEMPORARY)) pc.push_back(c);
                db->columns[tn] = pc;
                continue;
            }
            if (dry) {
                std::vector<Field> keys;
                for (size_t c = 0; c < cols.size(); c++) if (cols[c].type & T_KEY) keys.push_back(rec[c]);
                if (!mask || (name != u"File" && name != u"Component")) continue;
                if (t->find(keys)) { if (name == u"File" && key_col >= 0) dry->changed_files.insert(rec[key_col].str()); }
                else if (mask & 1) {
                    std::vector<Field> v(t->cols.size());
                    for (size_t c = 0; c < cols.size(); c++) v[at[c]] = rec[c];
                    dry->added.push_back({ name, v });
                }
                continue;
            }
            /* patches built from one base number their media alike: a patch's new medium takes the next free
             * DiskId when its own is taken (by another patch), and its PatchPackage row follows */
            if (tr && disk_col >= 0 && (mask & 1) && !rec[disk_col].null()) {
                std::vector<Field> k{ rec[disk_col] };
                if (t->find(k, &deleted)) {
                    int mx = 0;
                    for (auto &r : t->rows) if (!deleted.count(r.get())) mx = std::max(mx, r->v[at[disk_col]].integer());
                    tr->disk_map[rec[disk_col].integer()] = mx + 1;
                    rec[disk_col] = Field::of(mx + 1);
                }
            }
            if (tr && media_col >= 0 && !rec[media_col].null() && tr->disk_map.count(rec[media_col].integer()))
                rec[media_col] = Field::of(tr->disk_map[rec[media_col].integer()]);
            std::vector<Field> keys;
            for (size_t c = 0; c < cols.size(); c++) if (cols[c].type & T_KEY) keys.push_back(rec[c]);
            /* deleted rows stay in t->rows until the table is done (Compact): a lookup that scans skips them */
            std::shared_ptr<Row> row = t->find(keys, &deleted);
            if (!mask) {
                if (!row) { met |= XE_DELMISSINGROW; continue; }
                t->unindex_row(*row);
                deleted.insert(row.get());
                continue;
            }
            for (auto &b : blobs) db->set_stream(b.first, b.second);
            if (row) {
                if (mask & 1) { met |= XE_ADDEXISTINGROW; for (size_t c = 0; c < cols.size(); c++) row->v[at[c]] = rec[c]; }
                else for (size_t c = 0; c < cols.size(); c++) if (present[c] && !(cols[c].type & T_KEY)) row->v[at[c]] = rec[c];
            } else {
                if (!(mask & 1)) met |= XE_UPDATEMISSINGROW;
                auto r = patch_make_shared<Row>();
                if (!r) return ERROR_NOT_ENOUGH_MEMORY;
                r->v.resize(t->cols.size());
                for (size_t c = 0; c < cols.size(); c++) r->v[at[c]] = rec[c];
                t->add_row(r);
                if (tr && name == u"Feature" && (mask & 1) && !keys.empty()) tr->added_features.insert(keys[0].str());
            }
            if (tr && seq_col >= 0 && key_col >= 0 && present[seq_col] && !rec[seq_col].null()) tr->file_seq[rec[key_col].str()] = rec[seq_col].integer();
        }
        if (n != d.size()) return malformed(why, "a truncated record in " + u8(name));
    }
    if (dry) return ERROR_SUCCESS;
    if (!db->read_only) db->dirty = true;
    int bad = met & ~cond & 0x3F;
    if (bad) {
        char b[64];
        snprintf(b, sizeof b, "error conditions 0x%x not suppressed", bad);
        if (why.empty()) why = b;
        /* a patch's transforms: the conditions another patch from the same base causes (rows both add) are
         * not fatal */
        if (strict) return E_INSTALL_TRANSFORM_FAILURE;
        TT_TRACE("msi: patch transform: %s\n", why.c_str());
        why.clear();
    }
    return ERROR_SUCCESS;
}

static UINT transform_view_apply(Database *db, const Storage &stg, uint32_t sidx, std::string &why)
{
    StgStreams ss = scan(stg, sidx);
    std::vector<ustr> pool;
    bool long_refs = false;
    UINT cp = 0;
    {
        auto ip = ss.tables.find(u"_StringPool"), id = ss.tables.find(u"_StringData");
        std::vector<uint8_t> p, d;
        if (ip == ss.tables.end() || id == ss.tables.end() || !stg.read_stream(ip->second, p) || !stg.read_stream(id->second, d) ||
            !string_pool_decode(p, d, pool, long_refs, cp)) { why = "no string pool"; return E_INSTALL_TRANSFORM_FAILURE; }
    }
    size_t ref = long_refs ? 3 : 2;
    std::vector<std::shared_ptr<Row>> emitted;
    bool emit_oom = false;
    auto emit = [&](const ustr &tab, const ustr &col, const ustr &row, const ustr &data, const ustr &cur) {
        auto r = patch_make_shared<Row>();
        if (!r) { emit_oom = true; return; }
        r->temporary = true;
        r->v = { Field::of(tab), Field::of(col), Field::of(row), Field::of(data), Field::of(cur) };
        emitted.push_back(std::move(r));
    };
    std::map<ustr, std::vector<Column>> vcols;
    auto get_cols = [&](const ustr &name) -> std::vector<Column> * {
        auto it = vcols.find(name);
        if (it != vcols.end()) return &it->second;
        Table *t = db->table(name);
        if (!t || t->temporary) return nullptr;
        std::vector<Column> c;
        for (auto &x : t->cols) if (!(x.type & T_TEMPORARY)) c.push_back(x);
        return &(vcols[name] = std::move(c));
    };
    std::vector<ustr> order;
    for (const char16_t *n : { u"_Tables", u"_Columns" }) if (ss.tables.count(n)) order.push_back(n);
    for (auto &kv : ss.tables)
        if (kv.first != u"_Tables" && kv.first != u"_Columns" && kv.first != u"_StringPool" && kv.first != u"_StringData") order.push_back(kv.first);
    for (const ustr &name : order) {
        std::vector<uint8_t> d;
        if (!stg.read_stream(ss.tables[name], d)) return malformed(why, "unreadable stream");
        bool is_tables = name == u"_Tables", is_columns = name == u"_Columns";
        std::vector<Column> cols;
        Table *t = nullptr;
        if (is_tables) cols = { { u"Name", T_VALID | T_STRING | T_KEY | 64 } };
        else if (is_columns) cols = { { u"Table", T_VALID | T_STRING | T_KEY | 64 }, { u"Number", T_VALID | T_KEY | 2 }, { u"Name", T_VALID | T_STRING | 64 }, { u"Type", T_VALID | 2 } };
        else {
            auto *vc = get_cols(name);
            if (!vc) continue;
            cols = *vc;
            t = db->table(name);
            if (t && t->temporary) t = nullptr;
        }
        size_t n = 0;
        for (; n + 2 <= d.size();) {
            uint32_t mask = rd16(&d[n]);
            size_t ncols = (mask & 1) ? (mask >> 8) : cols.size();
            if (ncols > cols.size()) return malformed(why, "too many columns in " + u8(name));
            std::vector<bool> present(cols.size());
            size_t sz = 2;
            for (size_t i = 0; i < ncols; i++) {
                present[i] = (mask & 1) || (cols[i].type & T_KEY) || (i < 16 && ((mask >> i) & 1));
                if (present[i]) sz += col_width(cols[i].type, ref);
            }
            if (sz > d.size() - n) return malformed(why, "truncated record");
            std::vector<Field> rec(cols.size());
            size_t off = n + 2;
            for (size_t i = 0; i < ncols; i++) {
                if (!present[i]) continue;
                int type = cols[i].type;
                const uint8_t *p = &d[off];
                off += col_width(type, ref);
                if (is_binary(type)) {
                    ustr sn = name;
                    for (size_t k = 0; k < cols.size(); k++) if (cols[k].type & T_KEY) { sn += u'.'; sn += rec[k].str(); }
                    if (ss.streams.count(sn)) rec[i] = Field::of(sn);
                } else if (is_string(type)) {
                    uint32_t v = p[0] | p[1] << 8 | (ref == 3 ? p[2] << 16 : 0);
                    if (v >= pool.size()) return malformed(why, "bad string id");
                    if (v) rec[i] = Field::of(pool[v]);
                } else if (col_width(type, ref) == 2) {
                    uint32_t v = rd16(p);
                    if (v) rec[i] = Field::of((int)v - 0x8000);
                } else {
                    uint32_t v = rd32(p);
                    if (v) rec[i] = Field::of((int)(v ^ 0x80000000u));
                }
            }
            n += sz;
            if (is_tables) {
                ustr tn = rec[0].str();
                if (!mask) emit(tn, u"DROP", ustr(), ustr(), ustr());
                else { vcols[tn] = {}; emit(tn, u"CREATE", ustr(), ustr(), ustr()); }
                continue;
            }
            if (is_columns) {
                if (!mask) continue;
                ustr tn = rec[0].str();
                auto *vc = get_cols(tn);
                if (!vc) vc = &vcols[tn];
                int num = rec[1].null() ? (int)vc->size() + 1 : rec[1].integer();
                int type = rec[3].integer();
                if (num >= 1 && (size_t)num == vc->size() + 1) {
                    vc->push_back(Column{ rec[2].str(), type });
                    emit(tn, rec[2].str(), ustr(), itos(type), itos(num));
                }
                continue;
            }
            std::vector<Field> keys;
            ustr rk;
            for (size_t c = 0; c < cols.size(); c++) {
                if (cols[c].type & T_KEY) {
                    keys.push_back(rec[c]);
                    if (!rk.empty()) rk.push_back(u'\t');
                    rk += rec[c].str();
                }
            }
            if (!mask) { emit(name, u"DELETE", rk, ustr(), ustr()); continue; }
            std::shared_ptr<Row> cur = t ? t->find(keys) : nullptr;
            if (mask & 1) {
                for (size_t c = 0; c < cols.size(); c++)
                    if (present[c] && !(cols[c].type & T_KEY) && !rec[c].null())
                        emit(name, cols[c].name, rk, rec[c].str(), ustr());
                emit(name, u"INSERT", rk, ustr(), ustr());
            } else {
                for (size_t c = 0; c < cols.size(); c++) {
                    if (!present[c] || (cols[c].type & T_KEY)) continue;
                    ustr oldv;
                    if (cur && t) {
                        int tc = t->col(cols[c].name);
                        if (tc >= 0 && (size_t)tc < cur->v.size()) oldv = cur->v[tc].str();
                    }
                    emit(name, cols[c].name, rk, rec[c].str(), oldv);
                }
            }
        }
        if (n != d.size()) return malformed(why, "truncated stream");
        if (emit_oom) return ERROR_NOT_ENOUGH_MEMORY;
    }
    Table *tv = db->table(u"_TransformView");
    if (!tv) {
        std::unique_ptr<Table> nt(new (std::nothrow) Table());
        if (!nt) return ERROR_NOT_ENOUGH_MEMORY;
        nt->name = u"_TransformView";
        nt->temporary = true;
        nt->hold = 1;
        int g0 = T_VALID | T_STRING | T_SHORT | T_TEMPORARY;
        nt->cols = {
            { u"Table",   g0 | T_KEY },
            { u"Column",  g0 | T_KEY },
            { u"Row",     g0 | T_NULLABLE | T_KEY },
            { u"Data",    g0 | T_NULLABLE },
            { u"Current", g0 | T_NULLABLE },
        };
        tv = nt.get();
        db->tables[u"_TransformView"] = std::move(nt);
    } else {
        tv->hold++;
    }
    for (auto &r : emitted) tv->add_row_bulk(r);
    tv->finish_bulk_rows();
    return ERROR_SUCCESS;
}

/* MsiDatabaseApplyTransform */
UINT transform_apply_file(Database *db, const ustr &path, int cond)
{
    std::string u = unix_path(path);
    struct stat st;
    if (u.empty() || stat(u.c_str(), &st)) return E_OPEN_FAILED;
    Storage stg;
    if (!stg.open(u.c_str()) || memcmp(stg.root_clsid(), CLSID_MSI_TRANSFORM, 16)) return E_INSTALL_TRANSFORM_FAILURE;
    std::string why;
    tt::ScopedLock l(db->lock);
    if (cond & XE_VIEWTRANSFORM) return transform_view_apply(db, stg, 0, why);
    UINT r = transform_apply(db, stg, 0, cond, nullptr, why);
    if (r) TT_TRACE("msi: transform %s: %s\n", u.c_str(), why.c_str());
    return r;
}

/* summary information of a transform, Character Count: the validation flags (MSITRANSFORM_VALIDATE_*) in the
 * upper word, the error conditions to suppress (MSITRANSFORM_ERROR_*) in the lower one, as PatchWiz writes them
 * (0x0922001F: product, update version, new = base version, upgrade code; the five row/table conditions).
 * Bug: the halves were swapped. */
static int xform_flags(const SummaryInfo &si) { return (int)(((uint32_t)si.integer(16, 0) >> 16) & 0xFFFF); }
static int xform_conds(const SummaryInfo &si) { return si.integer(16, 0) & 0xFFFF; }

/* the transform's validation (summary information: xform_flags,
 * RevisionNumber "{from}version;{to}version;{UpgradeCode}", Template "platform;languages") */
static bool transform_valid(Database *db, const SummaryInfo &si, std::string &why)
{
    int flags = xform_flags(si);
    flags &= ~4;    /* the platform is not validated (Windows does not either) */
    ustr rev = si.str(9);
    ustr from_code, from_ver, upgrade;
    {
        size_t a = rev.find(u'}');
        if (!rev.empty() && rev[0] == u'{' && a != ustr::npos) {
            from_code = rev.substr(0, a + 1);
            size_t b = rev.find(u';', a);
            from_ver = rev.substr(a + 1, b == ustr::npos ? ustr::npos : b - a - 1);
            size_t c = rev.rfind(u';');
            if (c != ustr::npos && c > b && b != ustr::npos) upgrade = rev.substr(c + 1);
        }
    }
    if (flags & 2) {   /* PRODUCT */
        ustr pc = db_property(db, "ProductCode");
        if (!ieq(pc, from_code)) { why = "product code " + u8(pc) + " is not " + u8(from_code); return false; }
    }
    if (flags & 1) {   /* LANGUAGE */
        ustr t = si.str(7), lang = db_property(db, "ProductLanguage");
        size_t s = t.find(u';');
        ustr langs = s == ustr::npos ? ustr() : t.substr(s + 1);
        bool ok = langs.empty() || langs == u"0";
        size_t a = 0;
        while (!ok && a <= langs.size()) {
            size_t b = langs.find(u',', a);
            if (b == ustr::npos) b = langs.size();
            if (langs.substr(a, b - a) == lang) ok = true;
            a = b + 1;
        }
        if (!ok) { why = "language " + u8(lang) + " is not " + u8(langs); return false; }
    }
    if (flags & 0x800) {   /* UPGRADECODE */
        ustr up = db_property(db, "UpgradeCode");
        if (!ieq(up, upgrade)) { why = "upgrade code " + u8(up) + " is not " + u8(upgrade); return false; }
    }
    int fields = flags & 8 ? 1 : flags & 0x10 ? 2 : flags & 0x20 ? 3 : 0;
    int rel = flags & 0x7C0;
    if (fields || rel) {
        if (!fields) fields = 3;
        unsigned a[4], b[4];
        version_parts(db_property(db, "ProductVersion"), a);
        version_parts(from_ver, b);
        int cmp = 0;
        for (int i = 0; i < fields && !cmp; i++) cmp = a[i] < b[i] ? -1 : a[i] > b[i] ? 1 : 0;
        bool ok = rel == 0x40 ? cmp < 0 : rel == 0x80 ? cmp <= 0 : rel == 0x200 ? cmp >= 0 : rel == 0x400 ? cmp > 0 : cmp == 0;
        if (!ok) { why = "product version " + u8(db_property(db, "ProductVersion")) + " does not match " + u8(from_ver); return false; }
    }
    return true;
}

/* ------------------------------------------------------------------ patches */

UINT patch_open(const ustr &path, PatchFile &pf)
{
    pf = PatchFile();
    pf.path = path;
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return 14 /* ERROR_OUTOFMEMORY */;
    UINT r = db->open(path, 0, ustr());
    if (r == E_OPEN_FAILED) return E_PATCH_PACKAGE_OPEN_FAILED;
    if (r || memcmp(db->clsid, CLSID_MSI_PATCH, 16) || !db->suminfo) return E_PATCH_PACKAGE_INVALID;
    ustr rev = db->suminfo->str(9);
    if (rev.size() < 38 || rev[0] != u'{' || rev[37] != u'}' || !valid_guid(rev.substr(0, 38))) return E_PATCH_PACKAGE_INVALID;
    pf.code = rev.substr(0, 38);
    pf.obsoletes = rev.substr(38);
    pf.transforms = db->suminfo->str(8);
    pf.targets = split_semicolons(db->suminfo->str(7));
    pf.db = db;
    return ERROR_SUCCESS;
}

bool patch_applicable(Database *target, const PatchFile &pf)
{
    ustr pc = db_property(target, "ProductCode");
    bool listed = false;
    for (auto &t : pf.targets) if (ieq(t, pc)) listed = true;
    if (!listed) return false;
    for (auto &t : split_semicolons(pf.transforms)) {
        if (t[0] != u':') continue;
        int si = find_substorage(pf.db->stg, t.substr(1));
        if (si < 0) continue;
        SummaryInfo sum;
        std::string why;
        if (read_suminfo(pf.db->stg, scan(pf.db->stg, (uint32_t)si), sum) && transform_valid(target, sum, why)) return true;
    }
    return false;
}

std::vector<PatchSeq> patch_sequence(const PatchFile &pf, const ustr &product)
{
    std::vector<PatchSeq> out;
    std::vector<Ptr<Record>> rows;
    if (!pf.db->has_table(u"MsiPatchSequence")) return out;
    bool attrs = pf.db->run(u"SELECT `PatchFamily`, `ProductCode`, `Sequence`, `Attributes` FROM `MsiPatchSequence`", nullptr, &rows) == ERROR_SUCCESS;
    if (!attrs && pf.db->run(u"SELECT `PatchFamily`, `ProductCode`, `Sequence` FROM `MsiPatchSequence`", nullptr, &rows)) return out;
    std::vector<bool> specific;
    for (auto &r : rows) {
        /* a row for another product does not count */
        if (!product.empty() && !r->str(2).empty() && !ieq(r->str(2), product)) continue;
        int a = attrs ? r->integer(4) : 0;
        out.push_back({ r->str(1), r->str(3), a == NULLINT ? 0 : a });
        specific.push_back(!r->str(2).empty());
    }
    /* a family with a row for this product: its row for all products (NULL ProductCode) is ignored */
    std::vector<PatchSeq> kept;
    for (size_t i = 0; i < out.size(); i++) {
        bool drop = false;
        if (!specific[i] && !product.empty())
            for (size_t k = 0; k < out.size(); k++) if (specific[k] && out[k].family == out[i].family) drop = true;
        if (!drop) kept.push_back(out[i]);
    }
    return kept;
}

/* the patch codes a patch obsoletes: the GUIDs after its own in the RevisionNumber */
static std::vector<ustr> obsoleted_codes(const ustr &s)
{
    std::vector<ustr> out;
    for (size_t a = s.find(u'{'); a != ustr::npos && a + 38 <= s.size(); a = s.find(u'{', a + 1))
        if (valid_guid(s.substr(a, 38))) out.push_back(s.substr(a, 38));
    return out;
}

static void patch_metadata(const PatchFile &pf, PatchInfo &pi)
{
    if (!pf.db->has_table(u"MsiPatchMetadata")) return;
    std::vector<Ptr<Record>> rows;
    if (!pf.db->run(u"SELECT `Property`, `Value` FROM `MsiPatchMetadata` WHERE `Company` IS NULL", nullptr, &rows))
        for (auto &row : rows) {
            if (row->str(1) == u"AllowRemoval") { int v = 0; stoi_strict(row->str(2), v); pi.uninstallable = v ? 1 : 0; }
            else if (row->str(1) == u"DisplayName") pi.display_name = row->str(2);
            else if (row->str(1) == u"MoreInfoURL") pi.more_info = row->str(2);
        }
}

static bool targets(const PatchFile &pf, const ustr &pc)
{
    for (auto &t : pf.targets) if (ieq(t, pc)) return true;
    return false;
}

/* apply one patch to the package's database; registered: already applied to the installed product */
static UINT apply_patch(Package *p, const PatchFile &pf, const ustr &path, bool registered)
{
    UINT r;
    for (auto &x : p->patches) if (ieq(x.code, pf.code)) return ERROR_SUCCESS;
    Database *db = p->db.get();
    ustr pc = db_property(db, "ProductCode");
    if (!targets(pf, pc)) { p->log("Patch %s (%s) does not target %s", u8(path).c_str(), u8(pf.code).c_str(), u8(pc).c_str()); return E_PATCH_TARGET_NOT_FOUND; }
    std::set<int> old_media;
    if (Table *m = db->table(u"Media")) {
        int c = m->col(u"DiskId");
        if (c >= 0) for (auto &row : m->rows) old_media.insert(row->v[c].integer());
    }
    XformTrack tr;
    bool any = false;
    for (auto &t : split_semicolons(pf.transforms)) {
        if (t[0] != u':') continue;
        int si = find_substorage(pf.db->stg, t.substr(1));
        if (si < 0) { p->log("Patch %s: transform %s is missing", u8(pf.code).c_str(), u8(t).c_str()); return E_PATCH_PACKAGE_INVALID; }
        StgStreams ss = scan(pf.db->stg, (uint32_t)si);
        SummaryInfo sum;
        std::string why;
        if (!read_suminfo(pf.db->stg, ss, sum)) { p->log("Patch %s: transform %s has no summary information", u8(pf.code).c_str(), u8(t).c_str()); continue; }
        if (!transform_valid(db, sum, why)) { p->log("Patch %s: transform %s does not apply: %s", u8(pf.code).c_str(), u8(t).c_str(), why.c_str()); continue; }
        r = transform_apply(db, pf.db->stg, (uint32_t)si, xform_conds(sum), &tr, why, false);
        /* a broken transform makes the patch package invalid */
        if (r) { p->log("Patch %s: transform %s failed: %s", u8(pf.code).c_str(), u8(t).c_str(), why.c_str()); return E_PATCH_PACKAGE_INVALID; }
        any = true;
    }
    if (!any) { p->log("Patch %s: no transform applies to this product", u8(pf.code).c_str()); return E_PATCH_TARGET_NOT_FOUND; }
    if (tr.patch_rows) {
        TT_FIXME("msi: binary-delta patches (Patch table, PA19/PA30) are not supported\n");
        p->log("Patch %s: binary-delta file patches are not supported", u8(pf.code).c_str());
        return E_PATCH_PACKAGE_UNSUPPORTED;
    }
    /* the patch's media: cabinets in the patch, files numbered after everything already there */
    if (Table *m = db->table(u"Media")) {
        int cd = m->col(u"DiskId"), cl = m->col(u"LastSequence"), cc = m->col(u"Cabinet"), cs = m->col(u"Source");
        std::vector<std::shared_ptr<Row>> added;
        int base = 9999, next_disk = 100;
        if (cd >= 0 && cl >= 0)
            for (auto &row : m->rows) {
                if (old_media.count(row->v[cd].integer())) {
                    base = std::max(base, row->v[cl].integer());
                    next_disk = std::max(next_disk, row->v[cd].integer() + 1);
                } else added.push_back(row);
            }
        Table *f = db->table(u"File");
        int fk = f ? f->col(u"File") : -1, fs = f ? f->col(u"Sequence") : -1;
        if (f && fk >= 0 && fs >= 0)
            for (auto &row : f->rows) if (!tr.file_seq.count(row->v[fk].str()) && row->v[fs].integer() != NULLINT) base = std::max(base, row->v[fs].integer());
        std::stable_sort(added.begin(), added.end(), [cl](const std::shared_ptr<Row> &a, const std::shared_ptr<Row> &b) { return a->v[cl].integer() < b->v[cl].integer(); });
        std::vector<std::pair<int, ustr>> files;    /* (patch sequence, key) */
        for (auto &kv : tr.file_seq) files.push_back({ kv.second, kv.first });
        std::sort(files.begin(), files.end());
        ustr patch_src = u"MSPSRC";
        for (char16_t ch : pf.code) {
            if ((ch >= u'0' && ch <= u'9') || (ch >= u'A' && ch <= u'F')) patch_src.push_back(ch);
            else if (ch >= u'a' && ch <= u'f') patch_src.push_back((char16_t)(ch - u'a' + u'A'));
        }
        size_t fi = 0;
        int next = base + 1;
        std::map<int, int> renum_disk;
        for (size_t k = 0; k < added.size(); k++) {
            Row &row = *added[k];
            int last = row.v[cl].integer();
            for (; fi < files.size() && (files[fi].first <= last || k + 1 == added.size()); fi++) {
                Ptr<Record> prm(new (std::nothrow) Record(2));
                if (!prm) return 14 /* ERROR_OUTOFMEMORY */;
                prm->f[1] = Field::of(next); prm->f[2] = Field::of(files[fi].second);
                db->run_locked(u"UPDATE `File` SET `Sequence` = ? WHERE `File` = ?", prm.get(), nullptr);
                next++;
            }
            if (cd >= 0) {
                int old_disk = row.v[cd].integer();
                int new_disk = next_disk++;
                row.v[cd] = Field::of(new_disk);
                renum_disk[old_disk] = new_disk;
            }
            row.v[cl] = Field::of(next - 1);
            if (cs >= 0 && patch_src.size() > 6) row.v[cs] = Field::of(patch_src);
            if (cc < 0) continue;
            ustr cab = row.v[cc].str();
            if (cab.size() < 2 || cab[0] != u'#') continue;
            auto s = pf.db->stored_streams.find(cab.substr(1));
            if (s == pf.db->stored_streams.end()) { p->log("Patch %s: cabinet %s is missing", u8(pf.code).c_str(), u8(cab).c_str()); return E_PATCH_PACKAGE_INVALID; }
            /* keep original cabinet name unless another patch or base DB already has that stream */
            ustr base_name = cab.substr(1);
            bool name_taken = db->ext_streams.count(base_name) || db->stored_streams.count(base_name) || db->new_streams.count(base_name);
            ustr name = name_taken ? (u"TTpatch" + itos((long long)p->patches.size()) + u"." + base_name) : base_name;
            db->ext_streams[name] = Database::ExtStream{ pf.db, s->second };
            row.v[cc] = Field::of(u"#" + name);
        }
        if (!renum_disk.empty()) {
            m->invalidate_index();
            if (Table *pp = db->table(u"PatchPackage")) {
                int pm = pp->col(u"Media_");
                if (pm >= 0) for (auto &pr : pp->rows) {
                    auto it = renum_disk.find(pr->v[pm].integer());
                    if (it != renum_disk.end()) pr->v[pm] = Field::of(it->second);
                }
            }
        }
    }
    if (!registered) p->patch_added_features.insert(tr.added_features.begin(), tr.added_features.end());
    PatchInfo pi;
    pi.code = pf.code; pi.obsoletes = pf.obsoletes; pi.transforms = pf.transforms; pi.source = path; pi.registered = registered;
    if (registered) pi.local = path;
    patch_metadata(pf, pi);
    p->log("Patch %s (%s) applied%s", u8(pf.code).c_str(), u8(path).c_str(), registered ? " (registered)" : "");
    p->patches.push_back(pi);
    return ERROR_SUCCESS;
}

static ustr cl_value(const std::vector<std::pair<ustr, ustr>> &cl, const char *name)
{
    ustr v;
    for (auto &kv : cl) if (kv.first == S(name)) v = kv.second;
    return v;
}

/* the transforms of a patch that validate against the database */
static std::vector<uint32_t> valid_transforms(Database *db, const PatchFile &pf)
{
    std::vector<uint32_t> out;
    for (auto &t : split_semicolons(pf.transforms)) {
        if (t[0] != u':') continue;
        int si = find_substorage(pf.db->stg, t.substr(1));
        if (si < 0) continue;
        SummaryInfo sum;
        std::string why;
        if (read_suminfo(pf.db->stg, scan(pf.db->stg, (uint32_t)si), sum) && transform_valid(db, sum, why)) out.push_back((uint32_t)si);
    }
    return out;
}

UINT package_apply_customizations(Package *p, std::vector<std::pair<ustr, ustr>> &cl)
{
    Database *db = p->db.get();
    tt::ScopedLock l(db->lock);
    ustr pc = db_property(db, "ProductCode");
    bool machine = false, installed = !pc.empty() && product_registered(pc, &machine);
    /* customization transforms: the command line's, or those the product was installed with */
    ustr xf = cl_value(cl, "TRANSFORMS");
    bool xf_given = false;
    for (auto &kv : cl) if (kv.first == u"TRANSFORMS") xf_given = true;
    if (!xf_given && installed) xf = product_transforms(pc);
    ustr dir = p->package_path.substr(0, p->package_path.find_last_of(u'\\') + 1);
    ustr applied;
    for (ustr t : split_semicolons(xf)) {
        if (t[0] == u'@' || t[0] == u'|') t.erase(0, 1);   /* secure transforms: at the source / a full path */
        std::string why;
        UINT r;
        if (t[0] == u':') {
            int si = db->stg.dir.empty() ? -1 : find_substorage(db->stg, t.substr(1));
            if (si < 0) { p->log("Transform %s is not in the package", u8(t).c_str()); return E_INSTALL_TRANSFORM_FAILURE; }
            StgStreams ss = scan(db->stg, (uint32_t)si);
            SummaryInfo sum;
            if (!read_suminfo(db->stg, ss, sum) || !transform_valid(db, sum, why)) { p->log("Transform %s does not apply: %s", u8(t).c_str(), why.c_str()); return E_INSTALL_TRANSFORM_FAILURE; }
            r = transform_apply(db, db->stg, (uint32_t)si, xform_conds(sum), nullptr, why);
        } else {
            ustr path = (t.size() > 1 && (t[1] == u':' || t[0] == u'\\')) ? t : dir + t;
            std::string u = unix_path(path);
            Storage stg;
            if (u.empty() || !stg.open(u.c_str()) || memcmp(stg.root_clsid(), CLSID_MSI_TRANSFORM, 16)) { p->log("Transform %s cannot be opened", u8(path).c_str()); return E_INSTALL_TRANSFORM_FAILURE; }
            StgStreams ss = scan(stg, 0);
            SummaryInfo sum;
            if (!read_suminfo(stg, ss, sum) || !transform_valid(db, sum, why)) { p->log("Transform %s does not apply: %s", u8(path).c_str(), why.c_str()); return E_INSTALL_TRANSFORM_FAILURE; }
            r = transform_apply(db, stg, 0, xform_conds(sum), nullptr, why);
            t = path;
        }
        if (r) { p->log("Transform %s failed: %s", u8(t).c_str(), why.c_str()); return r; }
        p->log("Transform %s applied", u8(t).c_str());
        if (!applied.empty()) applied += u';';
        applied += t;
    }
    p->transforms = applied;    /* full paths (RegisterProduct caches the files) */
    /* patches: those registered with the product (except the ones being removed) and the new ones, in one
     * sequence. Bug: registered patches came first, so an older patch of a family applied after a newer one
     * won. */
    std::vector<ustr> remove = split_semicolons(cl_value(cl, "MSIPATCHREMOVE"));
    for (ustr &x : remove)
        if (!valid_guid(x)) { PatchFile pf; if (!patch_open(x, pf)) x = pf.code; }
    struct Cand { ustr path; bool registered; PatchFile pf; std::vector<PatchSeq> seq; DWORD state = 1; };
    std::vector<Cand> cands;
    std::vector<std::pair<PatchFile, std::vector<uint32_t>>> removed;   /* removed patches and their transforms for this product */
    bool changed = false;
    if (installed)
        for (auto &kv : product_patches(pc)) {
            bool drop = false;
            for (auto &x : remove) if (ieq(x, kv.first)) drop = true;
            Cand c{ kv.second, true, {}, {}, 1 };
            UINT r = patch_open(kv.second, c.pf);
            if (drop) {
                p->patches_removed.push_back(kv.first);
                changed = true;
                if (!r) { std::vector<uint32_t> v = valid_transforms(db, c.pf); removed.push_back({ c.pf, v }); }
                continue;
            }
            if (r) { p->log("Registered patch %s cannot be applied (%u)", u8(kv.first).c_str(), r); return r; }
            cands.push_back(std::move(c));
        }
    for (auto &path : split_semicolons(cl_value(cl, "PATCH"))) {
        Cand c{ (path.size() > 1 && (path[1] == u':' || path[0] == u'\\')) ? path : dir + path, false, {}, {}, 1 };
        if (UINT r = patch_open(c.path, c.pf)) { p->log("Patch %s: cannot be opened (%u)", u8(c.path).c_str(), r); return r; }
        if (!targets(c.pf, pc)) { p->log("Patch %s (%s) does not target %s", u8(c.path).c_str(), u8(c.pf.code).c_str(), u8(pc).c_str()); return E_PATCH_TARGET_NOT_FOUND; }
        bool dup = false;
        for (auto &x : cands) if (ieq(x.pf.code, c.pf.code)) dup = true;
        if (!dup) cands.push_back(std::move(c));
        changed = true;
    }
    for (auto &c : cands) c.seq = patch_sequence(c.pf, pc);
    /* sequence: a patch goes before the first one of its family with a higher sequence, else in the order
     * registered, then given */
    std::vector<size_t> order;
    for (size_t i = 0; i < cands.size(); i++) {
        size_t at = order.size();
        for (size_t k = 0; k < order.size() && at == order.size(); k++)
            for (auto &a : cands[i].seq) for (auto &b : cands[order[k]].seq) if (a.family == b.family && version_less(a.seq, b.seq)) at = k;
        order.insert(order.begin() + at, i);
    }
    /* supersedence (MsiPatchSequence: a later patch of the family with msidbPatchSequenceSupersedeEarlier) and
     * obsolescence (the codes in the RevisionNumber; Windows Installer 3.0+ uses them only for patches without
     * MsiPatchSequence): such patches stay registered, MSIPATCHSTATE_SUPERSEDED / _OBSOLETED, and are not applied */
    /* superseded only when every family of the patch is (Bug: one family was enough, and a two-family patch lost
     * the fix of its other family) */
    for (auto &x : cands) {
        bool all = !x.seq.empty();
        for (auto &a : x.seq) {
            bool sup = false;
            for (auto &y : cands)
                if (&x != &y) for (auto &b : y.seq) if ((b.attrs & 1) && a.family == b.family && version_less(a.seq, b.seq)) sup = true;
            if (!sup) all = false;
        }
        if (all) x.state = 2;
    }
    for (auto &y : cands) {
        if (y.state != 1 || !y.seq.empty()) continue;
        for (auto &code : obsoleted_codes(y.pf.obsoletes))
            for (auto &x : cands) if (&x != &y && x.state == 1 && ieq(x.pf.code, code)) x.state = 4;
    }
    for (size_t i : order) {
        Cand &c = cands[i];
        if (c.state == 1) {
            UINT r = apply_patch(p, c.pf, c.path, c.registered);
            if (r) { if (c.registered) p->log("Registered patch %s cannot be applied (%u)", u8(c.pf.code).c_str(), r); return r; }
            continue;
        }
        PatchInfo pi;
        pi.code = c.pf.code; pi.obsoletes = c.pf.obsoletes; pi.transforms = c.pf.transforms; pi.source = c.path; pi.registered = c.registered;
        if (c.registered) pi.local = c.path;
        pi.state = c.state;
        patch_metadata(c.pf, pi);
        p->log("Patch %s %s", u8(c.pf.code).c_str(), c.state == 2 ? "superseded" : "obsoleted");
        p->patches.push_back(pi);
    }
    /* removed patches: the files they changed are written again whatever their version (the patched file is
     * newer), the files and components only they added go (Bug: removal kept versioned files patched and left
     * the patch's own files installed). */
    for (auto &rm : removed) {
        DryScan ds;
        for (uint32_t si : rm.second) {
            std::string why;
            if (transform_apply(db, rm.first.db->stg, si, 0x3F, nullptr, why, false, &ds)) p->log("Patch %s: %s", u8(rm.first.code).c_str(), why.c_str());
        }
        for (auto &k : ds.changed_files) p->revert_files.insert(k);
        for (int pass = 0; pass < 2; pass++)    /* components before their files */
            for (auto &a : ds.added) {
                if ((a.first == u"Component") != (pass == 0)) continue;
                Table *t = db->table(a.first);
                std::vector<Field> keys;
                for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) keys.push_back(a.second[c]);
                if (keys.empty() || t->find(keys)) continue;
                auto row = patch_make_shared<Row>();
                if (!row) return ERROR_NOT_ENOUGH_MEMORY;
                row->v = a.second;
                t->add_row(row);
                if (pass == 0) p->patch_gone_comps.insert(keys[0].str());
                else {
                    int cc = t->col(u"Component_");
                    if (cc < 0 || !p->patch_gone_comps.count(row->v[cc].str())) p->patch_gone_files.insert(keys[0].str());
                }
                p->log("Patch %s: %s %s goes with it", u8(rm.first.code).c_str(), u8(a.first).c_str(), u8(keys[0].str()).c_str());
            }
    }
    /* a patch for an installed product reinstalls it */
    if (installed && changed && cl_value(cl, "REINSTALL").empty() && cl_value(cl, "REMOVE").empty()) cl.push_back({ u"REINSTALL", u"ALL" });
    return ERROR_SUCCESS;
}

} // namespace msi
