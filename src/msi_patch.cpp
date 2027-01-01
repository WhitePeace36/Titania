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
 * Binary-delta patches (Patch table rows: PA19/PA30 deltas against the installed or base files)
 * extract each patch stream from the embedded .msp cabinet, apply it via msdelta!ApplyDeltaB /
 * mspatcha!ApplyPatchToFileByBuffers, verify target size/MD5, honor msidbPatchAttributesNonVital,
 * and stage the patched output in an in-memory stored cabinet so InstallFiles delivers it with
 * full rollback journaling and in-use pending-rename support.
 */
#include "msi.h"
#include "cab.h"
#include "util/endian.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include <algorithm>
#include <array>
#include <errno.h>
#include <fcntl.h>
#include <new>
#include <openssl/evp.h>
#include <set>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

namespace msi {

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
    std::vector<std::pair<ustr, int>> patch_entries; /* (File_, Sequence) rows added/updated in Patch table */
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
        int patch_file_col = -1, patch_seq_col = -1;
        if (name == u"Patch") for (size_t c = 0; c < cols.size(); c++) { if (cols[c].name == u"File_") patch_file_col = (int)c; if (cols[c].name == u"Sequence") patch_seq_col = (int)c; }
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
                        auto b = tt::try_make_shared<Blob>();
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
                auto r = tt::try_make_shared<Row>();
                if (!r) return ERROR_NOT_ENOUGH_MEMORY;
                r->v.resize(t->cols.size());
                for (size_t c = 0; c < cols.size(); c++) r->v[at[c]] = rec[c];
                t->add_row(r);
                if (tr && name == u"Feature" && (mask & 1) && !keys.empty()) tr->added_features.insert(keys[0].str());
            }
            if (tr && seq_col >= 0 && key_col >= 0 && present[seq_col] && !rec[seq_col].null()) tr->file_seq[rec[key_col].str()] = rec[seq_col].integer();
            if (tr && patch_file_col >= 0 && patch_seq_col >= 0 && !rec[patch_file_col].null() && !rec[patch_seq_col].null())
                tr->patch_entries.push_back({ rec[patch_file_col].str(), rec[patch_seq_col].integer() });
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
        auto r = tt::try_make_shared<Row>();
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
    std::unordered_set<ustr> spec_fams;
    if (!product.empty())
        for (size_t i = 0; i < out.size(); i++) if (specific[i]) spec_fams.insert(out[i].family);
    std::vector<PatchSeq> kept;
    kept.reserve(out.size());
    for (size_t i = 0; i < out.size(); i++)
        if (specific[i] || product.empty() || !spec_fams.count(out[i].family)) kept.push_back(std::move(out[i]));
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

namespace {

struct MsiDeltaInput {
    const void *lpcStart;
    SIZE_T uSize;
    BOOL Editable;
};
struct MsiDeltaOutput {
    void *lpStart;
    SIZE_T uSize;
};

static ustr msi_long_filename(const ustr &fn)
{
    size_t bar = fn.find(u'|');
    return bar != ustr::npos ? fn.substr(bar + 1) : fn;
}

static bool read_regular_64k(const std::string &path, tt::TryBuf &out)
{
    out = tt::TryBuf();
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    std::unique_ptr<uint8_t[]> chunk(new (std::nothrow) uint8_t[65536]);
    if (!chunk) { close(fd); return false; }
    bool ok = true;
    for (;;) {
        ssize_t r = read(fd, chunk.get(), 65536);
        if (r == 0) break;
        if (r < 0) { if (errno == EINTR) continue; ok = false; break; }
        if (!out.append(chunk.get(), (size_t)r)) { ok = false; break; }
    }
    close(fd);
    return ok;
}

static bool verify_md5_words(const uint8_t *data, size_t len, const DWORD want[4])
{
    uint8_t digest[16] = {};
    unsigned int dlen = 0;
    if (!EVP_Digest(data, len, digest, &dlen, EVP_md5(), nullptr) || dlen != 16) return false;
    for (int i = 0; i < 4; i++) {
        if (tt_rd32_le(digest + i * 4) != want[i]) return false;
    }
    return true;
}

static bool extract_cab_entry_buf(tt_cab &cab, const ustr &wanted_upper, tt::TryBuf &out)
{
    out = tt::TryBuf();
    std::vector<bool> want(cab.files.size(), false);
    size_t found_idx = cab.files.size();
    for (size_t i = 0; i < cab.files.size(); i++) {
        if (upper(u16(cab.files[i].name.c_str())) == wanted_upper) {
            want[i] = true;
            found_idx = i;
            break;
        }
    }
    if (found_idx == cab.files.size()) return false;
    bool ok = cab.extract([&](size_t idx, const uint8_t *d, size_t n, bool) -> bool {
        if (idx != found_idx) return true;
        return n == 0 || out.append(d, n);
    }, want);
    return ok;
}

struct PatchedFileData {
    ustr file_key;
    tt::TryBuf bytes;
};

static bool build_stored_cab_blob(const std::vector<PatchedFileData> &items, std::shared_ptr<Blob> &out_blob)
{
    if (items.empty() || items.size() > 0xFFFFu) return false;
    size_t files_hdr_sz = 0;
    size_t total_data = 0;
    for (const auto &it : items) {
        std::string nm = u8(it.file_key);
        if (nm.empty() || it.bytes.size() > UINT32_MAX) return false;
        size_t ent_sz = 0;
        if (!tt::checked_add((size_t)16, nm.size() + 1, &ent_sz) ||
            !tt::checked_add(files_hdr_sz, ent_sz, &files_hdr_sz) ||
            !tt::checked_add(total_data, it.bytes.size(), &total_data))
            return false;
    }
    if (total_data > UINT32_MAX) return false;
    size_t nblocks = total_data ? ((total_data - 1) / 32768u + 1u) : 1u;
    if (nblocks > 0xFFFFu) return false;
    size_t files_off = 36u + 8u;
    size_t data_off = 0, blocks_hdr = 0, cab_sz = 0;
    if (!tt::checked_add(files_off, files_hdr_sz, &data_off) ||
        !tt::checked_mul(nblocks, (size_t)8, &blocks_hdr) ||
        !tt::checked_add(data_off, blocks_hdr, &cab_sz) ||
        !tt::checked_add(cab_sz, total_data, &cab_sz) ||
        cab_sz > UINT32_MAX || !tt::try_alloc_probe(cab_sz))
        return false;

    auto blob = tt::try_make_shared<Blob>();
    if (!blob) return false;
    blob->data.assign(cab_sz, 0);
    uint8_t *b = blob->data.data();

    /* CFHEADER (36B) */
    memcpy(b, "MSCF", 4);
    tt_wr32_le(b + 8, (uint32_t)cab_sz);
    tt_wr32_le(b + 16, (uint32_t)files_off);
    b[24] = 3; b[25] = 1;
    tt_wr16_le(b + 26, 1);
    tt_wr16_le(b + 28, (uint16_t)items.size());

    /* CFFOLDER (8B) */
    tt_wr32_le(b + 36, (uint32_t)data_off);
    tt_wr16_le(b + 40, (uint16_t)nblocks);
    tt_wr16_le(b + 42, 0 /* tcompTYPE_NONE */);

    /* CFFILE entries */
    size_t pos = files_off;
    uint32_t uoff = 0;
    for (const auto &it : items) {
        std::string nm = u8(it.file_key);
        tt_wr32_le(b + pos + 0, (uint32_t)it.bytes.size());
        tt_wr32_le(b + pos + 4, uoff);
        tt_wr16_le(b + pos + 8, 0);
        tt_wr16_le(b + pos + 10, 0x5421);
        tt_wr16_le(b + pos + 12, 0);
        tt_wr16_le(b + pos + 14, 0xA0 /* _A_ARCH | _A_NAME_IS_UTF */);
        memcpy(b + pos + 16, nm.c_str(), nm.size() + 1);
        pos += 16 + nm.size() + 1;
        uoff += (uint32_t)it.bytes.size();
    }

    /* Stream concatenated item bytes into <= 32768 B CFDATA blocks */
    pos = data_off;
    size_t cur_item = 0, cur_off = 0;
    for (size_t bi = 0; bi < nblocks; bi++) {
        size_t rem_block = 32768u;
        size_t block_pos = pos + 8;
        size_t block_written = 0;
        while (cur_item < items.size() && rem_block > 0) {
            const auto &it = items[cur_item];
            size_t avail = it.bytes.size() - cur_off;
            if (avail == 0) { cur_item++; cur_off = 0; continue; }
            size_t take = std::min(avail, rem_block);
            memcpy(b + block_pos + block_written, it.bytes.data() + cur_off, take);
            block_written += take;
            cur_off += take;
            rem_block -= take;
            if (cur_off == it.bytes.size()) { cur_item++; cur_off = 0; }
        }
        tt_wr32_le(b + pos + 0, 0);
        tt_wr16_le(b + pos + 4, (uint16_t)block_written);
        tt_wr16_le(b + pos + 6, (uint16_t)block_written);
        pos += 8 + block_written;
    }
    out_blob = std::move(blob);
    return true;
}

static UINT apply_binary_deltas(Package *p, Database *db, const PatchFile &pf, bool registered,
                                const std::set<int> &old_media, XformTrack &tr,
                                std::vector<PatchedFileData> &patched_out)
{
    Table *pt = db->table(u"Patch");
    if (!pt) return ERROR_SUCCESS;
    int pf_col = pt->col(u"File_"), ps_col = pt->col(u"Sequence"), pa_col = pt->col(u"Attributes"), psr_col = pt->col(u"StreamRef_");
    if (pf_col < 0 || ps_col < 0) return E_PATCH_PACKAGE_INVALID;

    /* Collect this patch's Patch rows (from tr.patch_entries, else all rows if Patch was newly added) */
    struct PatchRowInfo {
        ustr file_key;
        int seq = 0;
        int attrs = 0;
        ustr stream_ref;
    };
    std::set<std::pair<ustr, int>> want_keys;
    for (const auto &kv : tr.patch_entries) want_keys.insert({ upper(kv.first), kv.second });

    std::vector<PatchRowInfo> rows;
    for (const auto &r : pt->rows) {
        ustr fk = r->v[pf_col].str();
        int sq = r->v[ps_col].integer();
        if (fk.empty() || sq == NULLINT) continue;
        if (!want_keys.empty() && !want_keys.count({ upper(fk), sq })) continue;
        int at = (pa_col >= 0 && !r->v[pa_col].null()) ? r->v[pa_col].integer() : 0;
        ustr sr = (psr_col >= 0 && !r->v[psr_col].null()) ? r->v[psr_col].str() : ustr();
        rows.push_back({ fk, sq, at, sr });
    }
    if (rows.empty()) return ERROR_SUCCESS;
    std::stable_sort(rows.begin(), rows.end(), [](const PatchRowInfo &a, const PatchRowInfo &b) { return a.seq < b.seq; });

    /* Snapshot added Media rows & PatchPackage mapping BEFORE apply_patch renumbers Media */
    struct PatchMedia { int disk = 0, last = 0; ustr cab; };
    std::vector<PatchMedia> added_media, base_media;
    if (Table *m = db->table(u"Media")) {
        int cd = m->col(u"DiskId"), cl = m->col(u"LastSequence"), cc = m->col(u"Cabinet");
        if (cd >= 0 && cl >= 0 && cc >= 0) {
            for (const auto &row : m->rows) {
                PatchMedia pm{ row->v[cd].integer(), row->v[cl].integer(), row->v[cc].str() };
                if (old_media.count(pm.disk)) base_media.push_back(pm);
                else added_media.push_back(pm);
            }
        }
    }
    std::stable_sort(added_media.begin(), added_media.end(), [](const PatchMedia &a, const PatchMedia &b) { return a.last < b.last; });
    std::stable_sort(base_media.begin(), base_media.end(), [](const PatchMedia &a, const PatchMedia &b) { return a.last < b.last; });

    int pp_media_disk = -1;
    if (Table *pp = db->table(u"PatchPackage")) {
        int pid_col = pp->col(u"PatchId"), pm_col = pp->col(u"Media_");
        if (pid_col >= 0 && pm_col >= 0) {
            for (const auto &row : pp->rows) {
                if (ieq(row->v[pid_col].str(), pf.code)) {
                    pp_media_disk = row->v[pm_col].integer();
                    break;
                }
            }
        }
    }

    auto resolve_patch_cab_name = [&](int seq) -> ustr {
        for (const auto &pm : added_media)
            if (seq <= pm.last && pm.cab.size() > 1 && pm.cab[0] == u'#') return pm.cab.substr(1);
        if (pp_media_disk >= 0) {
            for (const auto &pm : added_media)
                if (pm.disk == pp_media_disk && pm.cab.size() > 1 && pm.cab[0] == u'#') return pm.cab.substr(1);
        }
        for (const auto &pm : added_media)
            if (pm.cab.size() > 1 && pm.cab[0] == u'#') return pm.cab.substr(1);
        return ustr();
    };

    /* Cache opened cabinets from pf.db */
    std::map<ustr, std::unique_ptr<tt_cab>> patch_cabs;
    auto open_patch_cab = [&](const ustr &cab_name) -> tt_cab * {
        if (cab_name.empty()) return nullptr;
        auto it = patch_cabs.find(cab_name);
        if (it != patch_cabs.end()) return it->second.get();
        std::function<bool(uint64_t, void *, size_t)> rd;
        uint64_t sz = 0;
        if (!pf.db->stream_reader(cab_name, rd, sz)) return nullptr;
        auto c = std::unique_ptr<tt_cab>(new (std::nothrow) tt_cab());
        if (!c) return nullptr;
        c->read = rd;
        if (!c->open()) return nullptr;
        tt_cab *raw = c.get();
        patch_cabs.emplace(cab_name, std::move(c));
        return raw;
    };

    /* Cache base cabinets from db for fresh installs / replayed registered patches */
    std::map<ustr, std::unique_ptr<tt_cab>> base_cabs;
    auto extract_base_file = [&](const ustr &file_key, int orig_seq, tt::TryBuf &src_out) -> bool {
        ustr cab_name;
        for (const auto &bm : base_media) {
            if (orig_seq <= bm.last && bm.cab.size() > 1 && bm.cab[0] == u'#') { cab_name = bm.cab.substr(1); break; }
        }
        if (cab_name.empty()) {
            for (const auto &bm : base_media)
                if (bm.cab.size() > 1 && bm.cab[0] == u'#') { cab_name = bm.cab.substr(1); break; }
        }
        if (cab_name.empty()) return false;
        tt_cab *bc = nullptr;
        auto it = base_cabs.find(cab_name);
        if (it != base_cabs.end()) bc = it->second.get();
        else {
            std::function<bool(uint64_t, void *, size_t)> rd;
            uint64_t sz = 0;
            if (!db->stream_reader(cab_name, rd, sz)) return false;
            auto c = std::unique_ptr<tt_cab>(new (std::nothrow) tt_cab());
            if (!c) return false;
            c->read = rd;
            if (!c->open()) return false;
            bc = c.get();
            base_cabs.emplace(cab_name, std::move(c));
        }
        return extract_cab_entry_buf(*bc, upper(file_key), src_out);
    };

#define MSI_PATCH_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
    using apply_delta_b_t = BOOL (WINAPI *)(int64_t, MsiDeltaInput, MsiDeltaInput, MsiDeltaOutput *);
    using delta_free_t = BOOL (WINAPI *)(void *);
    auto pApplyDeltaB = (apply_delta_b_t)MSI_PATCH_CACHED_API("msdelta", "ApplyDeltaB");
    auto pDeltaFree = (delta_free_t)MSI_PATCH_CACHED_API("msdelta", "DeltaFree");
    if (!pApplyDeltaB || !pDeltaFree) return E_PATCH_PACKAGE_UNSUPPORTED;

    ustr pc = db_property(db, "ProductCode");
    bool machine = false;
    bool prod_installed = !pc.empty() && product_registered(pc, &machine);

    Table *ft = db->table(u"File");
    Table *ct = db->table(u"Component");
    Table *ht = db->table(u"MsiFileHash");
    if (!ft) return E_PATCH_PACKAGE_INVALID;
    int f_key = ft->col(u"File"), f_comp = ft->col(u"Component_"), f_name = ft->col(u"FileName"),
        f_size = ft->col(u"FileSize"), f_seq = ft->col(u"Sequence");
    int c_key = ct ? ct->col(u"Component") : -1, c_id = ct ? ct->col(u"ComponentId") : -1,
        c_kp = ct ? ct->col(u"KeyPath") : -1;
    int h_key = ht ? ht->col(u"File_") : -1, h_p1 = ht ? ht->col(u"HashPart1") : -1,
        h_p2 = ht ? ht->col(u"HashPart2") : -1, h_p3 = ht ? ht->col(u"HashPart3") : -1,
        h_p4 = ht ? ht->col(u"HashPart4") : -1;

    /* Group Patch rows by upper(File_) preserving first-seen order */
    std::vector<ustr> file_order;
    std::map<ustr, std::vector<PatchRowInfo>> by_file;
    for (const auto &pr : rows) {
        ustr uk = upper(pr.file_key);
        if (!by_file.count(uk)) file_order.push_back(uk);
        by_file[uk].push_back(pr);
    }

    for (const ustr &uk : file_order) {
        const auto &candidates = by_file[uk];
        bool all_non_vital = true;
        for (const auto &pr : candidates) if (!(pr.attrs & 1 /* msidbPatchAttributesNonVital */)) all_non_vital = false;

        /* Find File row */
        std::shared_ptr<Row> frow;
        for (const auto &r : ft->rows) {
            if (f_key >= 0 && upper(r->v[f_key].str()) == uk) { frow = r; break; }
        }
        if (!frow) {
            if (all_non_vital) continue;
            p->log("Patch %s: binary-delta target file %s not found in File table", u8(pf.code).c_str(), u8(candidates[0].file_key).c_str());
            return E_PATCH_PACKAGE_INVALID;
        }
        ustr exact_key = frow->v[f_key].str();
        ustr comp_name = f_comp >= 0 ? frow->v[f_comp].str() : ustr();
        ustr fname = f_name >= 0 ? msi_long_filename(frow->v[f_name].str()) : ustr();
        int expect_size = (f_size >= 0 && !frow->v[f_size].null()) ? frow->v[f_size].integer() : 0;
        int orig_seq = (f_seq >= 0 && !frow->v[f_seq].null()) ? frow->v[f_seq].integer() : 0;

        /* Optional MsiFileHash target check */
        bool have_hash = false;
        DWORD want_hash[4] = {};
        if (ht && h_key >= 0 && h_p1 >= 0 && h_p2 >= 0 && h_p3 >= 0 && h_p4 >= 0) {
            for (const auto &hr : ht->rows) {
                if (upper(hr->v[h_key].str()) == uk) {
                    want_hash[0] = (DWORD)hr->v[h_p1].integer();
                    want_hash[1] = (DWORD)hr->v[h_p2].integer();
                    want_hash[2] = (DWORD)hr->v[h_p3].integer();
                    want_hash[3] = (DWORD)hr->v[h_p4].integer();
                    have_hash = true;
                    break;
                }
            }
        }

        /* Locate installed target file on disk (when product is registered) */
        std::string installed_unix;
        bool installed_exists = false;
        if (prod_installed && ct && c_key >= 0 && c_id >= 0 && !comp_name.empty()) {
            for (const auto &cr : ct->rows) {
                if (cr->v[c_key].str() == comp_name) {
                    ustr cid = cr->v[c_id].str();
                    ustr ckp = c_kp >= 0 ? cr->v[c_kp].str() : ustr();
                    ustr reg_kp;
                    if (!cid.empty() && component_registered_state(cid, pc, &reg_kp) == IS_LOCAL && !reg_kp.empty()) {
                        ustr win_target;
                        if (ieq(ckp, exact_key)) win_target = reg_kp;
                        else if (reg_kp.back() == u'\\') win_target = reg_kp + fname;
                        else {
                            size_t sl = reg_kp.find_last_of(u'\\');
                            if (sl != ustr::npos) win_target = reg_kp.substr(0, sl + 1) + fname;
                        }
                        if (!win_target.empty()) {
                            std::string u = unix_path(win_target);
                            struct stat st{};
                            if (!u.empty() && lstat(u.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
                                installed_unix = u;
                                installed_exists = true;
                            }
                        }
                    }
                    break;
                }
            }
        }

        /* Read source bytes (installed target file if present; fall back to base/prior-patch CAB) */
        tt::TryBuf disk_src, base_src;
        bool have_disk_src = false, have_base_src = false, tried_base_src = false;
        if (installed_exists) have_disk_src = read_regular_64k(installed_unix, disk_src);

        typedef BOOL (WINAPI *pa19_apply_t)(BYTE *, ULONG, BYTE *, ULONG, BYTE **, ULONG, ULONG *, void *, ULONG, void *, void *);
        typedef BOOL (WINAPI *vfree_t)(void *, SIZE_T, DWORD);
        auto pPa19Apply = (pa19_apply_t)MSI_PATCH_CACHED_API("mspatcha", "ApplyPatchToFileByBuffers");
        auto pVFree = (vfree_t)MSI_PATCH_CACHED_API("kernel32", "VirtualFree");

        auto try_apply_one = [&](const tt::TryBuf &src, const tt::TryBuf &delta, tt::TryBuf &res) -> bool {
            const uint8_t *out_ptr = nullptr;
            size_t out_sz = 0;
            struct FreeGuard {
                delta_free_t dfn; void *dp;
                vfree_t vfn; void *vp;
                ~FreeGuard() { if (dp && dfn) dfn(dp); if (vp && vfn) vfn(vp, 0, 0x8000u /* MEM_RELEASE */); }
            } fg{ pDeltaFree, nullptr, pVFree, nullptr };

            if (delta.size() >= 4 && memcmp(delta.data(), "PA19", 4) == 0) {
                if (!pPa19Apply || !pVFree || delta.size() > UINT32_MAX || src.size() > UINT32_MAX) return false;
                BYTE *pa19_out = nullptr;
                ULONG pa19_sz = 0;
                if (!pPa19Apply((BYTE *)delta.data(), (ULONG)delta.size(),
                                src.size() ? (BYTE *)src.data() : nullptr, (ULONG)src.size(),
                                &pa19_out, 0, &pa19_sz, nullptr, 0, nullptr, nullptr))
                    return false;
                fg.vp = pa19_out;
                out_ptr = pa19_out;
                out_sz = pa19_sz;
            } else {
                MsiDeltaInput sin{ src.size() ? src.data() : nullptr, src.size(), FALSE };
                MsiDeltaInput din{ delta.size() ? delta.data() : nullptr, delta.size(), FALSE };
                MsiDeltaOutput dout{ nullptr, 0 };
                if (!pApplyDeltaB(1LL /* DELTA_APPLY_ALLOW_PA19 */, sin, din, &dout)) return false;
                fg.dp = dout.lpStart;
                out_ptr = (const uint8_t *)dout.lpStart;
                out_sz = dout.uSize;
            }
            if (expect_size > 0 && out_sz != (size_t)expect_size) return false;
            if (have_hash && !verify_md5_words(out_ptr, out_sz, want_hash)) return false;
            res = tt::TryBuf();
            if (out_sz && !res.append(out_ptr, out_sz)) return false;
            return true;
        };

        bool file_patched = false;
        tt::TryBuf patched_bytes;
        for (const auto &pr : candidates) {
            ustr cab_name = resolve_patch_cab_name(pr.seq);
            tt_cab *cab = open_patch_cab(cab_name);
            if (!cab) continue;
            ustr entry_name = pr.stream_ref.empty() ? pr.file_key : pr.stream_ref;
            tt::TryBuf delta_buf;
            if (!extract_cab_entry_buf(*cab, upper(entry_name), delta_buf)) continue;
            if (have_disk_src && try_apply_one(disk_src, delta_buf, patched_bytes)) {
                file_patched = true;
                break;
            }
            if (!tried_base_src) {
                tried_base_src = true;
                have_base_src = extract_base_file(exact_key, orig_seq, base_src);
            }
            if (have_base_src && try_apply_one(base_src, delta_buf, patched_bytes)) {
                file_patched = true;
                break;
            }
        }

        /* Remove this File_ from tr.file_seq so the Media renumbering loop won't point it to the raw delta CAB */
        for (auto it = tr.file_seq.begin(); it != tr.file_seq.end(); ) {
            if (upper(it->first) == uk) it = tr.file_seq.erase(it);
            else ++it;
        }

        if (!file_patched) {
            if (all_non_vital) {
                p->log("Patch %s: non-vital binary delta for %s did not apply (skipped)", u8(pf.code).c_str(), u8(exact_key).c_str());
                continue;
            }
            p->log("Patch %s: binary delta for %s failed", u8(pf.code).c_str(), u8(exact_key).c_str());
            return E_INSTALL_FAILURE;
        }

        /* Deliver patched bytes via the in-memory stored CAB + Media row so InstallFiles handles
         * disk writes, rollback journaling, and in-use pending renames without premature disk mutation. */
        patched_out.push_back({ exact_key, std::move(patched_bytes) });
        p->log("Patch %s: binary delta staged for %s", u8(pf.code).c_str(), u8(exact_key).c_str());
    }

    (void)registered;
    return ERROR_SUCCESS;
}

} // namespace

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
    std::vector<PatchedFileData> delta_patched;
    if (tr.patch_rows) {
        r = apply_binary_deltas(p, db, pf, registered, old_media, tr, delta_patched);
        if (r) return r;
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
        /* Stage binary-delta patched outputs into a stored-mode in-memory CAB + Media row so InstallFiles
         * installs patched files on fresh installs and never clobbers already-patched installed files. */
        if (!delta_patched.empty() && cd >= 0 && cl >= 0 && cc >= 0) {
            std::shared_ptr<Blob> cab_blob;
            if (!build_stored_cab_blob(delta_patched, cab_blob)) return 14 /* ERROR_OUTOFMEMORY */;
            ustr cab_name = u"TTdelta" + itos((long long)p->patches.size()) + u".cab";
            while (db->new_streams.count(cab_name) || db->ext_streams.count(cab_name) || db->stored_streams.count(cab_name))
                cab_name = u"TTdelta_" + cab_name;
            db->set_stream(cab_name, cab_blob);
            int max_seq = next - 1;
            for (const auto &row : m->rows)
                if (row->v[cl].integer() != NULLINT) max_seq = std::max(max_seq, row->v[cl].integer());
            int dseq = max_seq + 1;
            for (const auto &dp : delta_patched) {
                Ptr<Record> prm(new (std::nothrow) Record(2));
                if (!prm) return 14 /* ERROR_OUTOFMEMORY */;
                prm->f[1] = Field::of(dseq); prm->f[2] = Field::of(dp.file_key);
                db->run_locked(u"UPDATE `File` SET `Sequence` = ? WHERE `File` = ?", prm.get(), nullptr);
                dseq++;
            }
            auto mrow = tt::try_make_shared<Row>();
            if (!mrow) return 14 /* ERROR_OUTOFMEMORY */;
            mrow->v.resize(m->cols.size());
            mrow->v[cd] = Field::of(next_disk++);
            mrow->v[cl] = Field::of(dseq - 1);
            mrow->v[cc] = Field::of(u"#" + cab_name);
            if (cs >= 0 && patch_src.size() > 6) mrow->v[cs] = Field::of(patch_src);
            m->add_row(mrow);
            m->invalidate_index();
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
        size_t add_len = t.size() + (applied.empty() ? 0u : 1u);
        if (!tt::try_str_reserve(applied, applied.size() + add_len)) return ERROR_NOT_ENOUGH_MEMORY;
        if (!applied.empty()) applied += u';';
        applied += t;
    }
    p->transforms = std::move(applied);    /* full paths (RegisterProduct caches the files) */
    /* patches: those registered with the product (except the ones being removed) and the new ones, in one
     * sequence. Bug: registered patches came first, so an older patch of a family applied after a newer one
     * won. */
    auto norm_code = [](const ustr &s) {
        ustr r = s;
        for (char16_t &ch : r) if (ch >= u'a' && ch <= u'z') ch = (char16_t)(ch - (u'a' - u'A'));
        return r;
    };
    std::vector<ustr> remove = split_semicolons(cl_value(cl, "MSIPATCHREMOVE"));
    std::unordered_set<ustr> remove_set;
    for (ustr &x : remove) {
        if (!valid_guid(x)) { PatchFile pf; if (!patch_open(x, pf)) x = pf.code; }
        ustr nx = norm_code(x);
        if (!remove_set.count(nx)) {
            if (!tt::try_hash_insert_probe(remove_set)) return ERROR_NOT_ENOUGH_MEMORY;
            remove_set.insert(std::move(nx));
        }
    }
    using Ver4 = std::array<unsigned, 4>;
    struct SeqEntry { ustr family; Ver4 ver; int attrs; };
    struct Cand { ustr path; bool registered; PatchFile pf; std::vector<SeqEntry> seq; DWORD state = 1; };
    std::vector<Cand> cands;
    std::unordered_set<ustr> seen_codes;
    std::vector<std::pair<PatchFile, std::vector<uint32_t>>> removed;   /* removed patches and their transforms for this product */
    bool changed = false;
    if (installed)
        for (auto &kv : product_patches(pc)) {
            bool drop = remove_set.count(norm_code(kv.first)) != 0;
            Cand c{ kv.second, true, {}, {}, 1 };
            UINT r = patch_open(kv.second, c.pf);
            if (drop) {
                if (!tt::try_vec_grow(p->patches_removed, p->patches_removed.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                p->patches_removed.push_back(std::move(kv.first));
                changed = true;
                if (!r) {
                    std::vector<uint32_t> v = valid_transforms(db, c.pf);
                    if (!tt::try_vec_grow(removed, removed.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                    removed.push_back({ std::move(c.pf), std::move(v) });
                }
                continue;
            }
            if (r) { p->log("Registered patch %s cannot be applied (%u)", u8(kv.first).c_str(), r); return r; }
            ustr nc = norm_code(c.pf.code);
            if (!tt::try_vec_grow(cands, cands.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
            if (!seen_codes.count(nc) && !tt::try_hash_insert_probe(seen_codes)) return ERROR_NOT_ENOUGH_MEMORY;
            seen_codes.insert(std::move(nc));
            cands.push_back(std::move(c));
        }
    for (auto &path : split_semicolons(cl_value(cl, "PATCH"))) {
        Cand c{ (path.size() > 1 && (path[1] == u':' || path[0] == u'\\')) ? path : dir + path, false, {}, {}, 1 };
        if (UINT r = patch_open(c.path, c.pf)) { p->log("Patch %s: cannot be opened (%u)", u8(c.path).c_str(), r); return r; }
        if (!targets(c.pf, pc)) { p->log("Patch %s (%s) does not target %s", u8(c.path).c_str(), u8(c.pf.code).c_str(), u8(pc).c_str()); return E_PATCH_TARGET_NOT_FOUND; }
        ustr nc = norm_code(c.pf.code);
        if (!seen_codes.count(nc)) {
            if (!tt::try_vec_grow(cands, cands.size() + 1u) || !tt::try_hash_insert_probe(seen_codes)) return ERROR_NOT_ENOUGH_MEMORY;
            seen_codes.insert(std::move(nc));
            cands.push_back(std::move(c));
        }
        changed = true;
    }
    for (auto &c : cands) {
        auto raw = patch_sequence(c.pf, pc);
        if (!tt::try_vec_grow(c.seq, raw.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (auto &s : raw) {
            Ver4 v;
            version_parts(s.seq, v.data());
            c.seq.push_back({ std::move(s.family), v, s.attrs });
        }
    }
    /* sequence: a patch goes before the first one of its family with a higher sequence, else in the order
     * registered, then given (order-statistic treap + per-family Pareto frontier: O((P + sum F) log P)) */
    struct OrderNode { OrderNode *l = nullptr, *r = nullptr, *p = nullptr; size_t sz = 1; uint32_t prio = 0; };
    auto pull = [](OrderNode *u) {
        u->sz = 1 + (u->l ? u->l->sz : 0) + (u->r ? u->r->sz : 0);
        if (u->l) u->l->p = u;
        if (u->r) u->r->p = u;
    };
    auto rank_of = [](const OrderNode *u) {
        size_t r = u->l ? u->l->sz : 0;
        for (const OrderNode *p = u->p; p; u = p, p = p->p)
            if (u == p->r) r += (p->l ? p->l->sz : 0) + 1;
        return r;
    };
    auto split_treap = [&](auto &self, OrderNode *u, size_t k, OrderNode *&a, OrderNode *&b) -> void {
        if (!u) { a = b = nullptr; return; }
        size_t ls = u->l ? u->l->sz : 0;
        if (k <= ls) { self(self, u->l, k, a, u->l); b = u; }
        else { self(self, u->r, k - ls - 1, u->r, b); a = u; }
        pull(u);
        if (a) a->p = nullptr;
        if (b) b->p = nullptr;
    };
    auto merge_treap = [&](auto &self, OrderNode *a, OrderNode *b) -> OrderNode * {
        if (!a || !b) return a ? a : b;
        if (a->prio > b->prio) { a->r = self(self, a->r, b); pull(a); a->p = nullptr; return a; }
        b->l = self(self, a, b->l); pull(b); b->p = nullptr; return b;
    };
    std::vector<OrderNode> nodes;
    if (!tt::try_vec_grow(nodes, cands.size())) return ERROR_NOT_ENOUGH_MEMORY;
    nodes.resize(cands.size());
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (auto &nd : nodes) { rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27; nd.prio = (uint32_t)((rng * 0x2545F4914F6CDD1DULL) >> 32); }
    OrderNode *root = nullptr;
    std::unordered_map<ustr, std::map<Ver4, OrderNode *>> fam_frontier;
    for (size_t i = 0; i < cands.size(); i++) {
        size_t at = i;
        for (const auto &a : cands[i].seq) {
            auto fit = fam_frontier.find(a.family);
            if (fit == fam_frontier.end()) continue;
            auto it = fit->second.upper_bound(a.ver);
            if (it != fit->second.end()) {
                size_t pos = rank_of(it->second);
                if (pos < at) at = pos;
            }
        }
        OrderNode *L = nullptr, *R = nullptr;
        split_treap(split_treap, root, at, L, R);
        root = merge_treap(merge_treap, merge_treap(merge_treap, L, &nodes[i]), R);
        OrderNode *nd = &nodes[i];
        for (const auto &a : cands[i].seq) {
            auto fit = fam_frontier.find(a.family);
            if (fit == fam_frontier.end()) {
                size_t kbytes = 0;
                if (__builtin_mul_overflow(a.family.size() + 1u, sizeof(char16_t), &kbytes) ||
                    !tt::try_hash_insert_probe(fam_frontier, kbytes))
                    return ERROR_NOT_ENOUGH_MEMORY;
                fit = fam_frontier.emplace(a.family, std::map<Ver4, OrderNode *>{}).first;
            }
            auto &fm = fit->second;
            auto it = fm.lower_bound(a.ver);
            if (it != fm.end() && rank_of(it->second) <= at) continue;
            if (it != fm.end() && it->first == a.ver) it->second = nd;
            else {
                if (!tt::try_alloc_probe(sizeof(std::pair<const Ver4, OrderNode *>) + 64u)) return ERROR_NOT_ENOUGH_MEMORY;
                it = fm.emplace_hint(it, a.ver, nd);
            }
            while (it != fm.begin()) {
                auto prev = std::prev(it);
                if (rank_of(prev->second) >= at) fm.erase(prev);
                else break;
            }
        }
    }
    std::vector<size_t> order;
    if (!tt::try_vec_grow(order, cands.size())) return ERROR_NOT_ENOUGH_MEMORY;
    std::vector<const OrderNode *> stk;
    for (const OrderNode *cur = root; cur || !stk.empty(); ) {
        while (cur) {
            if (!tt::try_vec_grow(stk, stk.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
            stk.push_back(cur);
            cur = cur->l;
        }
        cur = stk.back(); stk.pop_back();
        order.push_back((size_t)(cur - nodes.data()));
        cur = cur->r;
    }
    /* supersedence (MsiPatchSequence: a later patch of the family with msidbPatchSequenceSupersedeEarlier) and
     * obsolescence (the codes in the RevisionNumber; Windows Installer 3.0+ uses them only for patches without
     * MsiPatchSequence): such patches stay registered, MSIPATCHSTATE_SUPERSEDED / _OBSOLETED, and are not applied */
    /* superseded only when every family of the patch is (Bug: one family was enough, and a two-family patch lost
     * the fix of its other family) */
    struct FamSup { bool has_best = false, has_second = false; Ver4 best_ver{}, second_ver{}; size_t best_owner = 0; };
    std::unordered_map<ustr, FamSup> fam_sup;
    for (size_t yi = 0; yi < cands.size(); yi++) {
        for (const auto &b : cands[yi].seq) {
            if (!(b.attrs & 1)) continue;
            auto fit = fam_sup.find(b.family);
            if (fit == fam_sup.end()) {
                size_t kbytes = 0;
                if (__builtin_mul_overflow(b.family.size() + 1u, sizeof(char16_t), &kbytes) ||
                    !tt::try_hash_insert_probe(fam_sup, kbytes))
                    return ERROR_NOT_ENOUGH_MEMORY;
                fit = fam_sup.emplace(b.family, FamSup{}).first;
            }
            auto &fs = fit->second;
            if (!fs.has_best) {
                fs.has_best = true; fs.best_ver = b.ver; fs.best_owner = yi;
            } else if (yi == fs.best_owner) {
                if (b.ver > fs.best_ver) fs.best_ver = b.ver;
            } else if (b.ver > fs.best_ver) {
                fs.second_ver = fs.best_ver; fs.has_second = true;
                fs.best_ver = b.ver; fs.best_owner = yi;
            } else if (!fs.has_second || b.ver > fs.second_ver) {
                fs.second_ver = b.ver; fs.has_second = true;
            }
        }
    }
    for (size_t xi = 0; xi < cands.size(); xi++) {
        auto &x = cands[xi];
        bool all = !x.seq.empty();
        for (const auto &a : x.seq) {
            auto it = fam_sup.find(a.family);
            bool sup = false;
            if (it != fam_sup.end() && it->second.has_best) {
                if (it->second.best_owner != xi) sup = a.ver < it->second.best_ver;
                else sup = it->second.has_second && a.ver < it->second.second_ver;
            }
            if (!sup) { all = false; break; }
        }
        if (all) x.state = 2;
    }
    std::unordered_map<ustr, std::vector<size_t>> code_map;
    for (size_t xi = 0; xi < cands.size(); xi++) {
        ustr nc = norm_code(cands[xi].pf.code);
        auto cit = code_map.find(nc);
        if (cit == code_map.end()) {
            if (!tt::try_hash_insert_probe(code_map)) return ERROR_NOT_ENOUGH_MEMORY;
            cit = code_map.emplace(std::move(nc), std::vector<size_t>{}).first;
        }
        if (!tt::try_vec_grow(cit->second, cit->second.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        cit->second.push_back(xi);
    }
    for (size_t yi = 0; yi < cands.size(); yi++) {
        if (cands[yi].state != 1 || !cands[yi].seq.empty()) continue;
        for (auto &code : obsoleted_codes(cands[yi].pf.obsoletes)) {
            auto it = code_map.find(norm_code(code));
            if (it == code_map.end()) continue;
            for (size_t xi : it->second)
                if (xi != yi && cands[xi].state == 1) cands[xi].state = 4;
        }
    }
    for (size_t i : order) {
        Cand &c = cands[i];
        if (c.state == 1) {
            UINT r = apply_patch(p, c.pf, c.path, c.registered);
            if (r) { if (c.registered) p->log("Registered patch %s cannot be applied (%u)", u8(c.pf.code).c_str(), r); return r; }
            continue;
        }
        PatchInfo pi;
        if (!tt::try_str_reserve(pi.code, c.pf.code.size()) ||
            !tt::try_str_reserve(pi.obsoletes, c.pf.obsoletes.size()) ||
            !tt::try_str_reserve(pi.transforms, c.pf.transforms.size()) ||
            !tt::try_str_reserve(pi.source, c.path.size()) ||
            (c.registered && !tt::try_str_reserve(pi.local, c.path.size())))
            return ERROR_NOT_ENOUGH_MEMORY;
        pi.code = c.pf.code; pi.obsoletes = c.pf.obsoletes; pi.transforms = c.pf.transforms; pi.source = c.path; pi.registered = c.registered;
        if (c.registered) pi.local = c.path;
        pi.state = c.state;
        patch_metadata(c.pf, pi);
        p->log("Patch %s %s", u8(c.pf.code).c_str(), c.state == 2 ? "superseded" : "obsoleted");
        if (!tt::try_vec_grow(p->patches, p->patches.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        p->patches.push_back(std::move(pi));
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
        for (auto &k : ds.changed_files) {
            if (!p->revert_files.count(k)) {
                size_t kb = 0, need = 0;
                if (__builtin_mul_overflow(k.size() + 1u, sizeof(char16_t), &kb) ||
                    __builtin_add_overflow(sizeof(ustr) + 64u, kb, &need) ||
                    !tt::try_alloc_probe(need))
                    return ERROR_NOT_ENOUGH_MEMORY;
                p->revert_files.insert(k);
            }
        }
        for (int pass = 0; pass < 2; pass++)    /* components before their files */
            for (auto &a : ds.added) {
                if ((a.first == u"Component") != (pass == 0)) continue;
                Table *t = db->table(a.first);
                std::vector<Field> keys;
                for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) {
                    if (!tt::try_vec_grow(keys, keys.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                    keys.push_back(a.second[c]);
                }
                if (keys.empty() || t->find(keys)) continue;
                auto row = tt::try_make_shared<Row>();
                if (!row || !tt::try_vec_grow(row->v, a.second.size())) return ERROR_NOT_ENOUGH_MEMORY;
                row->v = a.second;
                t->add_row(row);
                auto insert_set = [](std::set<ustr> &dst, const ustr &val) -> bool {
                    if (dst.count(val)) return true;
                    size_t kb = 0, need = 0;
                    if (__builtin_mul_overflow(val.size() + 1u, sizeof(char16_t), &kb) ||
                        __builtin_add_overflow(sizeof(ustr) + 64u, kb, &need) ||
                        !tt::try_alloc_probe(need))
                        return false;
                    dst.insert(val);
                    return true;
                };
                if (pass == 0) {
                    if (!insert_set(p->patch_gone_comps, keys[0].str())) return ERROR_NOT_ENOUGH_MEMORY;
                } else {
                    int cc = t->col(u"Component_");
                    if (cc < 0 || !p->patch_gone_comps.count(row->v[cc].str())) {
                        if (!insert_set(p->patch_gone_files, keys[0].str())) return ERROR_NOT_ENOUGH_MEMORY;
                    }
                }
                p->log("Patch %s: %s %s goes with it", u8(rm.first.code).c_str(), u8(a.first).c_str(), u8(keys[0].str()).c_str());
            }
    }
    /* a patch for an installed product reinstalls it */
    if (installed && changed && cl_value(cl, "REINSTALL").empty() && cl_value(cl, "REMOVE").empty()) {
        if (!tt::try_vec_grow(cl, cl.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        cl.push_back({ u"REINSTALL", u"ALL" });
    }
    return ERROR_SUCCESS;
}

} // namespace msi
