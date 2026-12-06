/*
 * esent.dll: Extensible Storage Engine (JET Blue) implementation.
 *
 * Provides thread-safe JET instances, system parameters, sessions, nested transactions
 * (with snapshot rollback), attached/opened databases (with on-disk persistence),
 * tables, column schemas, cursors, record insertion/update/deletion, column retrieval,
 * and schema queries (JetGetTableColumnInfoW).
 */
#include "titania.h"
#include <algorithm>
#include <map>
#include <memory>
#include <string>
#include <vector>
#include <sys/stat.h>

namespace {

/* Standard JET_ERR return codes (from Windows esent.h) */
constexpr LONG JET_errSuccess             = 0;
constexpr LONG JET_wrnColumnNull          = 1004;
constexpr LONG JET_wrnBufferTruncated     = 1006;
constexpr LONG JET_wrnDatabaseAttached    = 1007;
constexpr LONG JET_errInvalidParameter    = -1003;
constexpr LONG JET_errOutOfMemory         = -1011;
constexpr LONG JET_errNotInitialized      = -1022;
constexpr LONG JET_errAlreadyInitialized  = -1030;
constexpr LONG JET_errBufferTooSmall      = -1038;
constexpr LONG JET_errInvalidBufferSize   = -1039;
constexpr LONG JET_errInvalidInstance     = -1085;
constexpr LONG JET_errNotInTransaction    = -1101;
constexpr LONG JET_errInvalidSesid        = -1104;
constexpr LONG JET_errDatabaseDuplicate   = -1201;
constexpr LONG JET_errDatabaseNotFound    = -1203;
constexpr LONG JET_errDatabaseCorrupted   = -1206;
constexpr LONG JET_errInvalidDatabaseId   = -1210;
constexpr LONG JET_errTableDuplicate      = -1303;
constexpr LONG JET_errObjectNotFound      = -1305;
constexpr LONG JET_errInvalidTableId      = -1310;
constexpr LONG JET_errColumnNotFound      = -1501;
constexpr LONG JET_errColumnDuplicate     = -1502;
constexpr LONG JET_errInvalidColumnType   = -1519;
constexpr LONG JET_errNoCurrentRecord     = -1603;
constexpr LONG JET_errUpdateNotPrepared   = -1607;
constexpr LONG JET_errFileNotFound        = -1811;
constexpr LONG JET_errFileAccessDenied    = -1813;

/* JET_Move special offsets */
constexpr LONG JET_MoveFirst_    = (LONG)0x80000000u;
constexpr LONG JET_MovePrevious_ = -1;
constexpr LONG JET_MoveNext_     = 1;
constexpr LONG JET_MoveLast_     = 0x7fffffff;

/* JET_PrepareUpdate modes */
constexpr ULONG JET_prepInsert_        = 0;
constexpr ULONG JET_prepReplace_       = 2;
constexpr ULONG JET_prepCancel_        = 3;
constexpr ULONG JET_prepReplaceNoLock_ = 4;

/* JET_RetrieveColumn / JET_SetColumn flags */
constexpr ULONG JET_bitRetrieveCopy_   = 0x00000001u;
constexpr ULONG JET_bitSetAppendLV_    = 0x00000001u;
constexpr ULONG JET_bitSetOverwriteLV_ = 0x00000004u;
constexpr ULONG JET_bitSetZeroLength_  = 0x00000020u;

/* JET_GetTableColumnInfo info levels */
constexpr ULONG JET_ColInfo_        = 0;
constexpr ULONG JET_ColInfoList_    = 1;
constexpr ULONG JET_ColInfoBase_    = 4;
constexpr ULONG JET_ColInfoByColid_ = 6;

/* Column types */
constexpr ULONG JET_coltypNil_          = 0;
constexpr ULONG JET_coltypBit_          = 1;
constexpr ULONG JET_coltypUnsignedByte_ = 2;
constexpr ULONG JET_coltypShort_        = 3;
constexpr ULONG JET_coltypLong_         = 4;
constexpr ULONG JET_coltypCurrency_     = 5;
constexpr ULONG JET_coltypIEEESingle_   = 6;
constexpr ULONG JET_coltypIEEEDouble_   = 7;
constexpr ULONG JET_coltypDateTime_     = 8;
constexpr ULONG JET_coltypBinary_       = 9;
constexpr ULONG JET_coltypText_         = 10;
constexpr ULONG JET_coltypLongBinary_   = 11;
constexpr ULONG JET_coltypLongText_     = 12;
constexpr ULONG JET_coltypUnsignedLong_ = 14;
constexpr ULONG JET_coltypLongLong_     = 15;
constexpr ULONG JET_coltypGUID_         = 16;
constexpr ULONG JET_coltypUnsignedShort_= 17;

/* Windows ABI structures (matching esent.h on x86 and x64) */
struct JET_COLUMNDEF_ {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wCollate;
    ULONG cbMax;
    ULONG grbit;
};

struct JET_COLUMNBASE_W_ {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wFiller;
    ULONG cbMax;
    ULONG grbit;
    WCHAR szBaseTableName[256];
    WCHAR szBaseColumnName[256];
};

struct JET_COLUMNLIST_ {
    ULONG     cbStruct;
    ULONG_PTR tableid;
    ULONG     cRecord;
    ULONG     columnidPresentationOrder;
    ULONG     columnidcolumnname;
    ULONG     columnidcolumnid;
    ULONG     columnidcoltyp;
    ULONG     columnidCountry;
    ULONG     columnidLangid;
    ULONG     columnidCp;
    ULONG     columnidCollate;
    ULONG     columnidcbMax;
    ULONG     columnidgrbit;
    ULONG     columnidDefault;
    ULONG     columnidBaseTableName;
    ULONG     columnidBaseColumnName;
    ULONG     columnidDefinitionName;
};

struct JET_RETINFO_ {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
    ULONG columnidNextTagged;
};

struct JET_SETINFO_ {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
};

struct ColumnDef {
    std::string name;
    ULONG columnid = 0;
    ULONG coltyp = 0;
    WORD  wCountry = 1;
    WORD  langid = 0x0409;
    WORD  cp = 1200;
    WORD  wCollate = 0;
    ULONG cbMax = 0;
    ULONG grbit = 0;
    bool  has_default = false;
    std::vector<BYTE> default_val;
};

struct RowData {
    ULONG id = 0;
    std::map<ULONG, std::vector<BYTE>> values;
};

struct TableData {
    std::string name;
    ULONG next_colid = 1;
    ULONG next_rowid = 1;
    std::vector<ColumnDef> columns;
    std::vector<RowData> rows;
};

struct DatabaseData {
    std::string path_key;   /* lowercase normalized Windows path */
    std::string unix_path;  /* host path for persistence */
    bool dirty = false;
    bool attached = true;
    std::map<std::string, TableData> tables; /* keyed by lowercase table name */
};

struct EseInstance {
    ULONG_PTR handle = 0;
    std::string name;
    bool initialized = false;
    std::map<ULONG, ULONG_PTR> num_params;
    std::map<ULONG, std::string> str_params;
    std::map<std::string, std::shared_ptr<DatabaseData>> databases; /* path_key -> db */
};

struct EseSession {
    ULONG_PTR handle = 0;
    ULONG_PTR inst_handle = 0;
    std::string user;
    std::map<ULONG, std::string> open_dbs; /* dbid -> path_key */
    ULONG next_dbid = 1;
    /* Transaction snapshot stack: each entry maps db path_key -> deep copy of tables */
    std::vector<std::map<std::string, std::map<std::string, TableData>>> tx_stack;
};

struct EseCursor {
    ULONG_PTR handle = 0;
    ULONG_PTR sesid = 0;
    ULONG dbid = 0;
    std::string db_key;
    std::string table_key;
    bool is_temp = false;
    TableData temp_table;
    int64_t row_index = -1; /* -1 = before first / invalid */
    bool update_prepared = false;
    ULONG update_mode = 0;
    RowData update_buf;
};

pthread_mutex_t g_ese_lock = PTHREAD_MUTEX_INITIALIZER;
ULONG_PTR g_next_inst = 0x45530001u;
ULONG_PTR g_next_ses  = 0x45531001u;
ULONG_PTR g_next_tbl  = 0x45532001u;
std::map<ULONG, ULONG_PTR> g_global_num_params;
std::map<ULONG, std::string> g_global_str_params;
std::map<ULONG_PTR, std::unique_ptr<EseInstance>> g_instances;
std::map<ULONG_PTR, std::unique_ptr<EseSession>> g_sessions;
std::map<ULONG_PTR, std::unique_ptr<EseCursor>> g_cursors;

std::string to_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return r;
}

std::string wstr_to_utf8(const WCHAR *w)
{
    if (!w) return {};
    tt::U8 u(w);
    return std::string(u.c_str());
}

void write_u32(std::vector<BYTE> &buf, uint32_t v)
{
    BYTE b[4]; memcpy(b, &v, 4);
    buf.insert(buf.end(), b, b + 4);
}
void write_u16(std::vector<BYTE> &buf, uint16_t v)
{
    BYTE b[2]; memcpy(b, &v, 2);
    buf.insert(buf.end(), b, b + 2);
}
void write_str(std::vector<BYTE> &buf, const std::string &s)
{
    write_u32(buf, (uint32_t)s.size());
    buf.insert(buf.end(), s.begin(), s.end());
}
bool read_u32(const BYTE *p, size_t len, size_t &off, uint32_t &out)
{
    if (off + 4 > len) return false;
    memcpy(&out, p + off, 4);
    off += 4;
    return true;
}
bool read_u16(const BYTE *p, size_t len, size_t &off, uint16_t &out)
{
    if (off + 2 > len) return false;
    memcpy(&out, p + off, 2);
    off += 2;
    return true;
}
bool read_str(const BYTE *p, size_t len, size_t &off, std::string &out)
{
    uint32_t n = 0;
    if (!read_u32(p, len, off, n) || n > len - off) return false;
    out.assign((const char *)(p + off), n);
    off += n;
    return true;
}

static const char ESE_MAGIC[8] = { 'T','T','E','S','E','0','1','\0' };

bool save_database_to_disk(DatabaseData &db)
{
    if (db.unix_path.empty()) return true;
    std::vector<BYTE> out;
    out.insert(out.end(), ESE_MAGIC, ESE_MAGIC + 8);
    write_u32(out, (uint32_t)db.tables.size());
    for (const auto &kv : db.tables) {
        const TableData &t = kv.second;
        write_str(out, t.name);
        write_u32(out, t.next_colid);
        write_u32(out, t.next_rowid);
        write_u32(out, (uint32_t)t.columns.size());
        for (const ColumnDef &c : t.columns) {
            write_str(out, c.name);
            write_u32(out, c.columnid);
            write_u32(out, c.coltyp);
            write_u16(out, c.wCountry);
            write_u16(out, c.langid);
            write_u16(out, c.cp);
            write_u16(out, c.wCollate);
            write_u32(out, c.cbMax);
            write_u32(out, c.grbit);
            out.push_back(c.has_default ? 1 : 0);
            write_u32(out, (uint32_t)c.default_val.size());
            out.insert(out.end(), c.default_val.begin(), c.default_val.end());
        }
        write_u32(out, (uint32_t)t.rows.size());
        for (const RowData &r : t.rows) {
            write_u32(out, r.id);
            write_u32(out, (uint32_t)r.values.size());
            for (const auto &cv : r.values) {
                write_u32(out, cv.first);
                write_u32(out, (uint32_t)cv.second.size());
                out.insert(out.end(), cv.second.begin(), cv.second.end());
            }
        }
    }
    FILE *f = fopen(db.unix_path.c_str(), "wb");
    if (!f) return false;
    bool ok = fwrite(out.data(), 1, out.size(), f) == out.size();
    fclose(f);
    if (ok) db.dirty = false;
    return ok;
}

LONG load_database_from_disk(const std::string &unix_path, DatabaseData &db)
{
    FILE *f = fopen(unix_path.c_str(), "rb");
    if (!f) return JET_errFileNotFound;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return JET_errFileAccessDenied; }
    if (sz < 12 || sz > 64L * 1024 * 1024) { fclose(f); return JET_errDatabaseCorrupted; }
    BYTE hdr[8];
    if (fread(hdr, 1, 8, f) != 8) {
        fclose(f);
        return JET_errFileAccessDenied;
    }
    if (memcmp(hdr, ESE_MAGIC, 8) != 0) {
        fclose(f);
        return JET_errDatabaseCorrupted;
    }
    std::vector<BYTE> data((size_t)sz);
    memcpy(data.data(), hdr, 8);
    if (fread(data.data() + 8, 1, (size_t)sz - 8, f) != (size_t)sz - 8) {
        fclose(f);
        return JET_errFileAccessDenied;
    }
    fclose(f);

    size_t off = 8;
    uint32_t ntables = 0;
    if (!read_u32(data.data(), data.size(), off, ntables) || ntables > 100000)
        return JET_errDatabaseCorrupted;
    db.tables.clear();
    for (uint32_t ti = 0; ti < ntables; ti++) {
        TableData t;
        uint32_t ncols = 0, nrows = 0;
        if (!read_str(data.data(), data.size(), off, t.name) ||
            !read_u32(data.data(), data.size(), off, t.next_colid) ||
            !read_u32(data.data(), data.size(), off, t.next_rowid) ||
            !read_u32(data.data(), data.size(), off, ncols) || ncols > 65536)
            return JET_errDatabaseCorrupted;
        for (uint32_t ci = 0; ci < ncols; ci++) {
            ColumnDef c;
            uint32_t def_sz = 0;
            if (!read_str(data.data(), data.size(), off, c.name) ||
                !read_u32(data.data(), data.size(), off, c.columnid) ||
                !read_u32(data.data(), data.size(), off, c.coltyp) ||
                !read_u16(data.data(), data.size(), off, c.wCountry) ||
                !read_u16(data.data(), data.size(), off, c.langid) ||
                !read_u16(data.data(), data.size(), off, c.cp) ||
                !read_u16(data.data(), data.size(), off, c.wCollate) ||
                !read_u32(data.data(), data.size(), off, c.cbMax) ||
                !read_u32(data.data(), data.size(), off, c.grbit) ||
                off >= data.size())
                return JET_errDatabaseCorrupted;
            c.has_default = data[off++] != 0;
            if (!read_u32(data.data(), data.size(), off, def_sz) || def_sz > data.size() - off)
                return JET_errDatabaseCorrupted;
            c.default_val.assign(data.data() + off, data.data() + off + def_sz);
            off += def_sz;
            t.columns.push_back(std::move(c));
        }
        if (!read_u32(data.data(), data.size(), off, nrows) || nrows > 10000000)
            return JET_errDatabaseCorrupted;
        for (uint32_t ri = 0; ri < nrows; ri++) {
            RowData r;
            uint32_t nvals = 0;
            if (!read_u32(data.data(), data.size(), off, r.id) ||
                !read_u32(data.data(), data.size(), off, nvals) || nvals > 65536)
                return JET_errDatabaseCorrupted;
            for (uint32_t vi = 0; vi < nvals; vi++) {
                uint32_t cid = 0, vsz = 0;
                if (!read_u32(data.data(), data.size(), off, cid) ||
                    !read_u32(data.data(), data.size(), off, vsz) || vsz > data.size() - off)
                    return JET_errDatabaseCorrupted;
                r.values[cid].assign(data.data() + off, data.data() + off + vsz);
                off += vsz;
            }
            t.rows.push_back(std::move(r));
        }
        std::string key = to_lower_ascii(t.name);
        db.tables[key] = std::move(t);
    }
    return JET_errSuccess;
}

EseInstance *find_instance(ULONG_PTR h)
{
    auto it = g_instances.find(h);
    return it == g_instances.end() ? nullptr : it->second.get();
}

EseSession *find_session(ULONG_PTR s, EseInstance **out_inst = nullptr)
{
    auto it = g_sessions.find(s);
    if (it == g_sessions.end()) return nullptr;
    EseInstance *inst = find_instance(it->second->inst_handle);
    if (!inst) return nullptr;
    if (out_inst) *out_inst = inst;
    return it->second.get();
}

TableData *resolve_cursor_table(EseCursor *cur, EseInstance *inst, DatabaseData **out_db = nullptr)
{
    if (cur->is_temp) {
        if (out_db) *out_db = nullptr;
        return &cur->temp_table;
    }
    auto dit = inst->databases.find(cur->db_key);
    if (dit == inst->databases.end()) return nullptr;
    if (out_db) *out_db = dit->second.get();
    auto tit = dit->second->tables.find(cur->table_key);
    if (tit == dit->second->tables.end()) return nullptr;
    return &tit->second;
}

ColumnDef *find_col_by_name(TableData &t, const std::string &name)
{
    std::string key = to_lower_ascii(name);
    for (auto &c : t.columns)
        if (to_lower_ascii(c.name) == key) return &c;
    return nullptr;
}

ColumnDef *find_col_by_id(TableData &t, ULONG id)
{
    for (auto &c : t.columns)
        if (c.columnid == id) return &c;
    return nullptr;
}

bool valid_coltyp(ULONG ct)
{
    return (ct >= JET_coltypBit_ && ct <= JET_coltypLongText_) ||
           (ct >= JET_coltypUnsignedLong_ && ct <= JET_coltypUnsignedShort_);
}

ULONG default_cbmax_for_coltyp(ULONG ct)
{
    switch (ct) {
    case JET_coltypBit_: case JET_coltypUnsignedByte_: return 1;
    case JET_coltypShort_: case JET_coltypUnsignedShort_: return 2;
    case JET_coltypLong_: case JET_coltypUnsignedLong_: case JET_coltypIEEESingle_: return 4;
    case JET_coltypCurrency_: case JET_coltypIEEEDouble_: case JET_coltypDateTime_: case JET_coltypLongLong_: return 8;
    case JET_coltypGUID_: return 16;
    case JET_coltypBinary_: case JET_coltypText_: return 255;
    default: return 0x7fffffff;
    }
}

void write_wstr_fixed(WCHAR *dst, size_t cap, const std::string &src)
{
    memset(dst, 0, cap * sizeof(WCHAR));
    if (!cap) return;
    WCHAR *w = tt_a2w(src.c_str(), -1, 65001);
    if (!w) return;
    size_t n = tt_wcslen(w);
    if (n >= cap) n = cap - 1;
    memcpy(dst, w, n * sizeof(WCHAR));
    dst[n] = 0;
    free(w);
}

} /* anonymous namespace */

static WINAPI LONG tt_JetCreateInstanceW(ULONG_PTR *pinstance, const WCHAR *szInstanceName)
{
    if (!pinstance || !tt_mem_writable(pinstance, sizeof(*pinstance)))
        return JET_errInvalidParameter;
    tt::ScopedLock lk(g_ese_lock);
    auto inst = std::make_unique<EseInstance>();
    inst->handle = g_next_inst++;
    inst->name = szInstanceName ? wstr_to_utf8(szInstanceName) : "default";
    inst->num_params = g_global_num_params;
    inst->str_params = g_global_str_params;
    ULONG_PTR h = inst->handle;
    g_instances[h] = std::move(inst);
    *pinstance = h;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCreateInstanceA(ULONG_PTR *pinstance, const char *szInstanceName)
{
    if (!szInstanceName) return tt_JetCreateInstanceW(pinstance, nullptr);
    tt::A16 w(szInstanceName);
    return tt_JetCreateInstanceW(pinstance, w.c_str());
}

static WINAPI LONG tt_JetSetSystemParameterW(ULONG_PTR *pinstance, ULONG_PTR sesid, ULONG paramid, ULONG_PTR lParam, const WCHAR *szParam)
{
    (void)sesid;
    tt::ScopedLock lk(g_ese_lock);
    std::string sval = szParam ? wstr_to_utf8(szParam) : std::string();
    if (!pinstance) {
        g_global_num_params[paramid] = lParam;
        if (szParam) g_global_str_params[paramid] = sval;
        return JET_errSuccess;
    }
    if (!tt_mem_readable(pinstance, sizeof(*pinstance)))
        return JET_errInvalidParameter;
    if (*pinstance == 0) {
        g_global_num_params[paramid] = lParam;
        if (szParam) g_global_str_params[paramid] = sval;
        return JET_errSuccess;
    }
    EseInstance *inst = find_instance(*pinstance);
    if (!inst) return JET_errInvalidInstance;
    inst->num_params[paramid] = lParam;
    if (szParam) inst->str_params[paramid] = sval;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetSystemParameterW(ULONG_PTR instance, ULONG_PTR sesid, ULONG paramid, ULONG_PTR *plParam, WCHAR *szParam, ULONG cbMax)
{
    (void)sesid;
    tt::ScopedLock lk(g_ese_lock);
    const std::map<ULONG, ULONG_PTR> *nm = &g_global_num_params;
    const std::map<ULONG, std::string> *sm = &g_global_str_params;
    if (instance != 0) {
        EseInstance *inst = find_instance(instance);
        if (!inst) return JET_errInvalidInstance;
        nm = &inst->num_params;
        sm = &inst->str_params;
    }
    if (plParam) {
        if (!tt_mem_writable(plParam, sizeof(*plParam))) return JET_errInvalidParameter;
        auto it = nm->find(paramid);
        *plParam = (it != nm->end()) ? it->second : 0;
    }
    if (szParam && cbMax >= sizeof(WCHAR)) {
        if (!tt_mem_writable(szParam, cbMax)) return JET_errInvalidParameter;
        auto it = sm->find(paramid);
        std::string s = (it != sm->end()) ? it->second : std::string();
        WCHAR *w = tt_a2w(s.c_str(), -1, 65001);
        size_t chars = w ? tt_wcslen(w) : 0;
        size_t max_chars = cbMax / sizeof(WCHAR) - 1;
        size_t copy = std::min(chars, max_chars);
        if (copy && w) memcpy(szParam, w, copy * sizeof(WCHAR));
        szParam[copy] = 0;
        free(w);
        if (chars > max_chars) return JET_wrnBufferTruncated;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetInit2(ULONG_PTR *pinstance, ULONG grbit)
{
    (void)grbit;
    tt::ScopedLock lk(g_ese_lock);
    if (!pinstance) {
        /* Default implicit instance accessible via handle 0 (legacy JetInit(NULL) pattern) */
        EseInstance *existing = find_instance(0);
        if (existing) {
            if (existing->initialized) return JET_errAlreadyInitialized;
            existing->initialized = true;
            return JET_errSuccess;
        }
        auto inst = std::make_unique<EseInstance>();
        inst->handle = 0;
        inst->name = "default";
        inst->initialized = true;
        inst->num_params = g_global_num_params;
        inst->str_params = g_global_str_params;
        g_instances[0] = std::move(inst);
        return JET_errSuccess;
    }
    if (!tt_mem_writable(pinstance, sizeof(*pinstance)))
        return JET_errInvalidParameter;
    if (*pinstance == 0) {
        auto inst = std::make_unique<EseInstance>();
        inst->handle = g_next_inst++;
        inst->name = "default";
        inst->initialized = true;
        inst->num_params = g_global_num_params;
        inst->str_params = g_global_str_params;
        ULONG_PTR h = inst->handle;
        g_instances[h] = std::move(inst);
        *pinstance = h;
        return JET_errSuccess;
    }
    EseInstance *inst = find_instance(*pinstance);
    if (!inst) return JET_errInvalidInstance;
    if (inst->initialized) return JET_errAlreadyInitialized;
    inst->initialized = true;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetInit(ULONG_PTR *pinstance)
{
    return tt_JetInit2(pinstance, 0);
}

static WINAPI LONG tt_JetTerm2(ULONG_PTR instance, ULONG grbit)
{
    (void)grbit;
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = find_instance(instance);
    if (!inst) return JET_errInvalidInstance;
    /* Persist any dirty databases */
    for (auto &kv : inst->databases) {
        if (kv.second->dirty) save_database_to_disk(*kv.second);
    }
    /* Close all sessions and cursors belonging to this instance */
    for (auto it = g_sessions.begin(); it != g_sessions.end(); ) {
        if (it->second->inst_handle == instance) {
            ULONG_PTR sid = it->first;
            for (auto cit = g_cursors.begin(); cit != g_cursors.end(); ) {
                if (cit->second->sesid == sid) cit = g_cursors.erase(cit);
                else ++cit;
            }
            it = g_sessions.erase(it);
        } else {
            ++it;
        }
    }
    g_instances.erase(instance);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetTerm(ULONG_PTR instance)
{
    return tt_JetTerm2(instance, 0);
}

static WINAPI LONG tt_JetBeginSessionW(ULONG_PTR instance, ULONG_PTR *psesid, const WCHAR *szUserName, const WCHAR *szPassword)
{
    (void)szPassword;
    if (!psesid || !tt_mem_writable(psesid, sizeof(*psesid)))
        return JET_errInvalidParameter;
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = find_instance(instance);
    if (!inst) return JET_errInvalidInstance;
    if (!inst->initialized) return JET_errNotInitialized;
    auto ses = std::make_unique<EseSession>();
    ses->handle = g_next_ses++;
    ses->inst_handle = instance;
    ses->user = szUserName ? wstr_to_utf8(szUserName) : "admin";
    ULONG_PTR h = ses->handle;
    g_sessions[h] = std::move(ses);
    *psesid = h;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetEndSession(ULONG_PTR sesid, ULONG grbit)
{
    (void)grbit;
    tt::ScopedLock lk(g_ese_lock);
    if (g_sessions.find(sesid) == g_sessions.end())
        return JET_errInvalidSesid;
    for (auto cit = g_cursors.begin(); cit != g_cursors.end(); ) {
        if (cit->second->sesid == sesid) cit = g_cursors.erase(cit);
        else ++cit;
    }
    g_sessions.erase(sesid);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCreateDatabase2W(ULONG_PTR sesid, const WCHAR *szFilename, ULONG cpgDatabaseSizeMax, ULONG *pdbid, ULONG grbit)
{
    (void)cpgDatabaseSizeMax;
    if (!szFilename || !pdbid || !tt_mem_writable(pdbid, sizeof(*pdbid)))
        return JET_errInvalidParameter;
    std::string wpath = wstr_to_utf8(szFilename);
    if (wpath.empty()) return JET_errInvalidParameter;
    std::string key = to_lower_ascii(wpath);
    char *up = tt_win_to_unix(wpath.c_str());
    std::string unix_path = up ? std::string(up) : std::string();
    free(up);

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    bool overwrite = (grbit & 0x00000200u) != 0; /* JET_bitDbOverwriteExisting */
    if (!overwrite && inst->databases.count(key))
        return JET_errDatabaseDuplicate;
    if (!overwrite && !unix_path.empty()) {
        struct stat st;
        if (stat(unix_path.c_str(), &st) == 0)
            return JET_errDatabaseDuplicate;
    }
    auto db = std::make_shared<DatabaseData>();
    db->path_key = key;
    db->unix_path = unix_path;
    db->attached = true;
    db->dirty = true;
    if (!unix_path.empty() && !save_database_to_disk(*db))
        return JET_errFileAccessDenied;
    inst->databases[key] = db;
    ULONG id = ses->next_dbid++;
    ses->open_dbs[id] = key;
    *pdbid = id;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCreateDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename, const WCHAR *szConnect, ULONG *pdbid, ULONG grbit)
{
    (void)szConnect;
    return tt_JetCreateDatabase2W(sesid, szFilename, 0, pdbid, grbit);
}

static WINAPI LONG tt_JetAttachDatabase2W(ULONG_PTR sesid, const WCHAR *szFilename, ULONG cpgDatabaseSizeMax, ULONG grbit)
{
    (void)cpgDatabaseSizeMax; (void)grbit;
    if (!szFilename) return JET_errInvalidParameter;
    std::string wpath = wstr_to_utf8(szFilename);
    if (wpath.empty()) return JET_errInvalidParameter;
    std::string key = to_lower_ascii(wpath);
    char *up = tt_win_to_unix(wpath.c_str());
    std::string unix_path = up ? std::string(up) : std::string();
    free(up);

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto it = inst->databases.find(key);
    if (it != inst->databases.end() && it->second->attached)
        return JET_wrnDatabaseAttached;

    auto db = std::make_shared<DatabaseData>();
    db->path_key = key;
    db->unix_path = unix_path;
    db->attached = true;
    if (unix_path.empty()) return JET_errFileNotFound;
    LONG err = load_database_from_disk(unix_path, *db);
    if (err != JET_errSuccess) return err;
    inst->databases[key] = db;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetAttachDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename, ULONG grbit)
{
    return tt_JetAttachDatabase2W(sesid, szFilename, 0, grbit);
}

static WINAPI LONG tt_JetDetachDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename)
{
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    if (!szFilename) {
        for (auto &kv : inst->databases) {
            if (kv.second->dirty) save_database_to_disk(*kv.second);
        }
        inst->databases.clear();
        return JET_errSuccess;
    }
    std::string key = to_lower_ascii(wstr_to_utf8(szFilename));
    auto it = inst->databases.find(key);
    if (it == inst->databases.end()) return JET_errDatabaseNotFound;
    if (it->second->dirty) save_database_to_disk(*it->second);
    inst->databases.erase(it);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetOpenDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename, const WCHAR *szConnect, ULONG *pdbid, ULONG grbit)
{
    (void)szConnect; (void)grbit;
    if (!szFilename || !pdbid || !tt_mem_writable(pdbid, sizeof(*pdbid)))
        return JET_errInvalidParameter;
    std::string key = to_lower_ascii(wstr_to_utf8(szFilename));
    if (key.empty()) return JET_errInvalidParameter;

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto it = inst->databases.find(key);
    if (it == inst->databases.end() || !it->second->attached)
        return JET_errDatabaseNotFound;
    ULONG id = ses->next_dbid++;
    ses->open_dbs[id] = key;
    *pdbid = id;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCloseDatabase(ULONG_PTR sesid, ULONG dbid, ULONG grbit)
{
    (void)grbit;
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto it = ses->open_dbs.find(dbid);
    if (it == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
    auto dit = inst->databases.find(it->second);
    if (dit != inst->databases.end() && dit->second->dirty)
        save_database_to_disk(*dit->second);
    ses->open_dbs.erase(it);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCreateTableW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName, ULONG lPages, ULONG lDensity, ULONG_PTR *ptableid)
{
    (void)lPages; (void)lDensity;
    if (!szTableName || !ptableid || !tt_mem_writable(ptableid, sizeof(*ptableid)))
        return JET_errInvalidParameter;
    std::string tname = wstr_to_utf8(szTableName);
    if (tname.empty()) return JET_errInvalidParameter;
    std::string tkey = to_lower_ascii(tname);

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto oit = ses->open_dbs.find(dbid);
    if (oit == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
    auto dit = inst->databases.find(oit->second);
    if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
    DatabaseData &db = *dit->second;
    if (db.tables.count(tkey)) return JET_errTableDuplicate;
    TableData td;
    td.name = tname;
    db.tables[tkey] = std::move(td);
    db.dirty = true;
    if (ses->tx_stack.empty()) save_database_to_disk(db);

    auto cur = std::make_unique<EseCursor>();
    cur->handle = g_next_tbl++;
    cur->sesid = sesid;
    cur->dbid = dbid;
    cur->db_key = oit->second;
    cur->table_key = tkey;
    cur->row_index = -1;
    ULONG_PTR h = cur->handle;
    g_cursors[h] = std::move(cur);
    *ptableid = h;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetDeleteTableW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName)
{
    if (!szTableName) return JET_errInvalidParameter;
    std::string tkey = to_lower_ascii(wstr_to_utf8(szTableName));
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto oit = ses->open_dbs.find(dbid);
    if (oit == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
    auto dit = inst->databases.find(oit->second);
    if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
    if (!dit->second->tables.erase(tkey)) return JET_errObjectNotFound;
    dit->second->dirty = true;
    if (ses->tx_stack.empty()) save_database_to_disk(*dit->second);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetAddColumnW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szColumnName,
                                    const JET_COLUMNDEF_ *pcolumndef, const void *pvDefault, ULONG cbDefault, ULONG *pcolumnid)
{
    if (!szColumnName || !pcolumndef || !tt_mem_readable(pcolumndef, sizeof(*pcolumndef)))
        return JET_errInvalidParameter;
    if (pcolumnid && !tt_mem_writable(pcolumnid, sizeof(*pcolumnid)))
        return JET_errInvalidParameter;
    if (cbDefault && (!pvDefault || !tt_mem_readable(pvDefault, cbDefault)))
        return JET_errInvalidParameter;
    if (!valid_coltyp(pcolumndef->coltyp))
        return JET_errInvalidColumnType;
    std::string cname = wstr_to_utf8(szColumnName);
    if (cname.empty()) return JET_errInvalidParameter;

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    DatabaseData *db = nullptr;
    TableData *t = resolve_cursor_table(cit->second.get(), inst, &db);
    if (!t) return JET_errInvalidTableId;
    if (find_col_by_name(*t, cname)) return JET_errColumnDuplicate;

    ColumnDef c;
    c.name = cname;
    c.columnid = t->next_colid++;
    c.coltyp = pcolumndef->coltyp;
    c.wCountry = pcolumndef->wCountry ? pcolumndef->wCountry : 1;
    c.langid = pcolumndef->langid ? pcolumndef->langid : 0x0409;
    c.cp = pcolumndef->cp ? pcolumndef->cp : 1200;
    c.wCollate = pcolumndef->wCollate;
    c.cbMax = pcolumndef->cbMax ? pcolumndef->cbMax : default_cbmax_for_coltyp(pcolumndef->coltyp);
    c.grbit = pcolumndef->grbit;
    if (pvDefault && cbDefault) {
        c.has_default = true;
        c.default_val.assign((const BYTE *)pvDefault, (const BYTE *)pvDefault + cbDefault);
    }
    ULONG cid = c.columnid;
    t->columns.push_back(std::move(c));
    if (db) {
        db->dirty = true;
        if (ses->tx_stack.empty()) save_database_to_disk(*db);
    }
    if (pcolumnid) *pcolumnid = cid;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetOpenTableW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName,
                                    const void *pvParameters, ULONG cbParameters, ULONG grbit, ULONG_PTR *ptableid)
{
    (void)pvParameters; (void)cbParameters; (void)grbit;
    if (!szTableName || !ptableid || !tt_mem_writable(ptableid, sizeof(*ptableid)))
        return JET_errInvalidParameter;
    std::string tkey = to_lower_ascii(wstr_to_utf8(szTableName));
    if (tkey.empty()) return JET_errInvalidParameter;

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto oit = ses->open_dbs.find(dbid);
    if (oit == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
    auto dit = inst->databases.find(oit->second);
    if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
    auto tit = dit->second->tables.find(tkey);
    if (tit == dit->second->tables.end()) return JET_errObjectNotFound;

    auto cur = std::make_unique<EseCursor>();
    cur->handle = g_next_tbl++;
    cur->sesid = sesid;
    cur->dbid = dbid;
    cur->db_key = oit->second;
    cur->table_key = tkey;
    cur->row_index = tit->second.rows.empty() ? -1 : 0;
    ULONG_PTR h = cur->handle;
    g_cursors[h] = std::move(cur);
    *ptableid = h;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCloseTable(ULONG_PTR sesid, ULONG_PTR tableid)
{
    tt::ScopedLock lk(g_ese_lock);
    if (g_sessions.find(sesid) == g_sessions.end())
        return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    g_cursors.erase(cit);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetBeginTransaction(ULONG_PTR sesid)
{
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    std::map<std::string, std::map<std::string, TableData>> snap;
    for (const auto &kv : inst->databases)
        snap[kv.first] = kv.second->tables;
    ses->tx_stack.push_back(std::move(snap));
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCommitTransaction(ULONG_PTR sesid, ULONG grbit)
{
    (void)grbit;
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    if (ses->tx_stack.empty()) return JET_errNotInTransaction;
    ses->tx_stack.pop_back();
    if (ses->tx_stack.empty()) {
        for (auto &kv : inst->databases)
            if (kv.second->dirty) save_database_to_disk(*kv.second);
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetRollback(ULONG_PTR sesid, ULONG grbit)
{
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    if (ses->tx_stack.empty()) return JET_errNotInTransaction;
    bool rollback_all = (grbit & 0x00000001u) != 0; /* JET_bitRollbackAll */
    auto snap = rollback_all ? std::move(ses->tx_stack.front()) : std::move(ses->tx_stack.back());
    if (rollback_all) ses->tx_stack.clear();
    else ses->tx_stack.pop_back();
    for (auto &kv : snap) {
        auto dit = inst->databases.find(kv.first);
        if (dit != inst->databases.end()) {
            dit->second->tables = std::move(kv.second);
            dit->second->dirty = true;
        }
    }
    for (auto &ckv : g_cursors) {
        if (ckv.second->sesid == sesid) {
            ckv.second->update_prepared = false;
            ckv.second->row_index = -1;
        }
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetPrepareUpdate(ULONG_PTR sesid, ULONG_PTR tableid, ULONG prep)
{
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;

    if (prep == JET_prepCancel_) {
        cur->update_prepared = false;
        cur->update_buf = {};
        return JET_errSuccess;
    }
    if (prep == JET_prepInsert_) {
        cur->update_prepared = true;
        cur->update_mode = JET_prepInsert_;
        cur->update_buf = {};
        for (const auto &c : t->columns) {
            if (c.has_default) cur->update_buf.values[c.columnid] = c.default_val;
        }
        return JET_errSuccess;
    }
    if (prep == JET_prepReplace_ || prep == JET_prepReplaceNoLock_) {
        if (cur->row_index < 0 || (size_t)cur->row_index >= t->rows.size())
            return JET_errNoCurrentRecord;
        cur->update_prepared = true;
        cur->update_mode = JET_prepReplace_;
        cur->update_buf = t->rows[(size_t)cur->row_index];
        return JET_errSuccess;
    }
    return JET_errInvalidParameter;
}

static WINAPI LONG tt_JetSetColumn(ULONG_PTR sesid, ULONG_PTR tableid, ULONG columnid,
                                   const void *pvData, ULONG cbData, ULONG grbit, const JET_SETINFO_ *psetinfo)
{
    if (cbData && (!pvData || !tt_mem_readable(pvData, cbData)))
        return JET_errInvalidParameter;
    ULONG ib_lv = 0;
    if (psetinfo) {
        if (!tt_mem_readable(psetinfo, sizeof(*psetinfo)) || psetinfo->cbStruct < sizeof(*psetinfo))
            return JET_errInvalidParameter;
        ib_lv = psetinfo->ibLongValue;
    }
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    if (!cur->update_prepared) return JET_errUpdateNotPrepared;
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    ColumnDef *col = find_col_by_id(*t, columnid);
    if (!col) return JET_errColumnNotFound;

    if (cbData == 0) {
        if (grbit & JET_bitSetZeroLength_) {
            cur->update_buf.values[columnid].clear();
        } else {
            cur->update_buf.values.erase(columnid);
        }
        return JET_errSuccess;
    }
    constexpr uint64_t MAX_COL_SIZE = 64ull * 1024 * 1024;
    if (cbData > MAX_COL_SIZE) return JET_errInvalidBufferSize;
    const BYTE *src = (const BYTE *)pvData;
    auto &dst = cur->update_buf.values[columnid];
    if (grbit & JET_bitSetAppendLV_) {
        if ((uint64_t)dst.size() + (uint64_t)cbData > MAX_COL_SIZE)
            return JET_errInvalidBufferSize;
        dst.insert(dst.end(), src, src + cbData);
    } else if (grbit & JET_bitSetOverwriteLV_) {
        uint64_t end = (uint64_t)ib_lv + (uint64_t)cbData;
        if (end > MAX_COL_SIZE)
            return JET_errInvalidBufferSize;
        if (end > dst.size()) dst.resize((size_t)end);
        memcpy(dst.data() + ib_lv, src, cbData);
    } else {
        dst.assign(src, src + cbData);
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetUpdate(ULONG_PTR sesid, ULONG_PTR tableid, void *pvBookmark, ULONG cbBookmark, ULONG *pcbActual)
{
    if (cbBookmark && pvBookmark && !tt_mem_writable(pvBookmark, cbBookmark))
        return JET_errInvalidParameter;
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(*pcbActual)))
        return JET_errInvalidParameter;

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    if (!cur->update_prepared) return JET_errUpdateNotPrepared;
    DatabaseData *db = nullptr;
    TableData *t = resolve_cursor_table(cur, inst, &db);
    if (!t) return JET_errInvalidTableId;

    ULONG rowid = 0;
    if (cur->update_mode == JET_prepInsert_) {
        cur->update_buf.id = t->next_rowid++;
        rowid = cur->update_buf.id;
        t->rows.push_back(std::move(cur->update_buf));
        cur->row_index = (int64_t)(t->rows.size() - 1);
    } else {
        if (cur->row_index < 0 || (size_t)cur->row_index >= t->rows.size())
            return JET_errNoCurrentRecord;
        rowid = t->rows[(size_t)cur->row_index].id;
        cur->update_buf.id = rowid;
        t->rows[(size_t)cur->row_index] = std::move(cur->update_buf);
    }
    cur->update_prepared = false;
    cur->update_buf = {};
    if (db) {
        db->dirty = true;
        if (ses->tx_stack.empty()) save_database_to_disk(*db);
    }
    if (pcbActual) *pcbActual = sizeof(ULONG);
    if (pvBookmark) {
        if (cbBookmark < sizeof(ULONG)) return JET_errBufferTooSmall;
        memcpy(pvBookmark, &rowid, sizeof(ULONG));
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetDelete(ULONG_PTR sesid, ULONG_PTR tableid)
{
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    DatabaseData *db = nullptr;
    TableData *t = resolve_cursor_table(cur, inst, &db);
    if (!t) return JET_errInvalidTableId;
    if (cur->row_index < 0 || (size_t)cur->row_index >= t->rows.size())
        return JET_errNoCurrentRecord;
    t->rows.erase(t->rows.begin() + cur->row_index);
    cur->row_index = -1;
    if (db) {
        db->dirty = true;
        if (ses->tx_stack.empty()) save_database_to_disk(*db);
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetMove(ULONG_PTR sesid, ULONG_PTR tableid, LONG cRow, ULONG grbit)
{
    (void)grbit;
    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    if (t->rows.empty()) {
        cur->row_index = -1;
        return JET_errNoCurrentRecord;
    }
    int64_t n = (int64_t)t->rows.size();
    if (cRow == JET_MoveFirst_) {
        cur->row_index = 0;
        return JET_errSuccess;
    }
    if (cRow == JET_MoveLast_) {
        cur->row_index = n - 1;
        return JET_errSuccess;
    }
    int64_t target;
    if (cur->row_index < 0) {
        target = (cRow > 0) ? (cRow - 1) : (cRow < 0 ? n + cRow : -1);
    } else {
        target = cur->row_index + (int64_t)cRow;
    }
    if (target < 0 || target >= n) {
        cur->row_index = -1;
        return JET_errNoCurrentRecord;
    }
    cur->row_index = target;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetRetrieveColumn(ULONG_PTR sesid, ULONG_PTR tableid, ULONG columnid,
                                        void *pvData, ULONG cbData, ULONG *pcbActual, ULONG grbit, JET_RETINFO_ *pretinfo)
{
    if (cbData && (!pvData || !tt_mem_writable(pvData, cbData)))
        return JET_errInvalidParameter;
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(*pcbActual)))
        return JET_errInvalidParameter;
    ULONG ib_lv = 0;
    if (pretinfo) {
        if (!tt_mem_readable(pretinfo, sizeof(*pretinfo)) || pretinfo->cbStruct < sizeof(*pretinfo))
            return JET_errInvalidParameter;
        ib_lv = pretinfo->ibLongValue;
    }

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    ColumnDef *col = find_col_by_id(*t, columnid);
    if (!col) return JET_errColumnNotFound;

    const RowData *row = nullptr;
    if ((grbit & JET_bitRetrieveCopy_) && cur->update_prepared) {
        row = &cur->update_buf;
    } else {
        if (cur->row_index < 0 || (size_t)cur->row_index >= t->rows.size())
            return JET_errNoCurrentRecord;
        row = &t->rows[(size_t)cur->row_index];
    }

    auto vit = row->values.find(columnid);
    const std::vector<BYTE> *val = nullptr;
    if (vit != row->values.end()) {
        val = &vit->second;
    } else if (col->has_default) {
        val = &col->default_val;
    } else {
        if (pcbActual) *pcbActual = 0;
        return JET_wrnColumnNull;
    }
    if (ib_lv >= val->size()) {
        if (pcbActual) *pcbActual = 0;
        return JET_errSuccess;
    }
    ULONG avail = (ULONG)(val->size() - ib_lv);
    if (pcbActual) *pcbActual = avail;
    ULONG to_copy = std::min(avail, cbData);
    if (to_copy && pvData) memcpy(pvData, val->data() + ib_lv, to_copy);
    return (cbData < avail) ? JET_wrnBufferTruncated : JET_errSuccess;
}

static WINAPI LONG tt_JetGetTableColumnInfoW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szColumnName,
                                             void *pvResult, ULONG cbMax, ULONG InfoLevel)
{
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax))
        return JET_errInvalidParameter;

    tt::ScopedLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;

    if (InfoLevel == JET_ColInfo_ || InfoLevel == JET_ColInfoByColid_) {
        if (cbMax < sizeof(JET_COLUMNDEF_)) return JET_errInvalidBufferSize;
        ColumnDef *col = nullptr;
        if (InfoLevel == JET_ColInfoByColid_) {
            if (!szColumnName || !tt_mem_readable(szColumnName, sizeof(ULONG)))
                return JET_errInvalidParameter;
            ULONG cid = *(const ULONG *)szColumnName;
            col = find_col_by_id(*t, cid);
        } else {
            if (!szColumnName) return JET_errInvalidParameter;
            col = find_col_by_name(*t, wstr_to_utf8(szColumnName));
        }
        if (!col) return JET_errColumnNotFound;
        JET_COLUMNDEF_ def = {};
        def.cbStruct = sizeof(def);
        def.columnid = col->columnid;
        def.coltyp   = col->coltyp;
        def.wCountry = col->wCountry;
        def.langid   = col->langid;
        def.cp       = col->cp;
        def.wCollate = col->wCollate;
        def.cbMax    = col->cbMax;
        def.grbit    = col->grbit;
        memcpy(pvResult, &def, sizeof(def));
        return JET_errSuccess;
    }
    if (InfoLevel == JET_ColInfoBase_) {
        if (cbMax < sizeof(JET_COLUMNBASE_W_)) return JET_errInvalidBufferSize;
        if (!szColumnName) return JET_errInvalidParameter;
        ColumnDef *col = find_col_by_name(*t, wstr_to_utf8(szColumnName));
        if (!col) return JET_errColumnNotFound;
        JET_COLUMNBASE_W_ base = {};
        base.cbStruct = sizeof(base);
        base.columnid = col->columnid;
        base.coltyp   = col->coltyp;
        base.wCountry = col->wCountry;
        base.langid   = col->langid;
        base.cp       = col->cp;
        base.cbMax    = col->cbMax;
        base.grbit    = col->grbit;
        write_wstr_fixed(base.szBaseTableName, 256, t->name);
        write_wstr_fixed(base.szBaseColumnName, 256, col->name);
        memcpy(pvResult, &base, sizeof(base));
        return JET_errSuccess;
    }
    if (InfoLevel == JET_ColInfoList_) {
        if (cbMax < sizeof(JET_COLUMNLIST_)) return JET_errInvalidBufferSize;
        auto tmp = std::make_unique<EseCursor>();
        tmp->handle = g_next_tbl++;
        tmp->sesid = sesid;
        tmp->is_temp = true;
        tmp->temp_table.name = "$ColumnList";
        /* Define standard metadata columns */
        auto add_meta_col = [&](const char *n, ULONG ct, ULONG mx) -> ULONG {
            ColumnDef mc;
            mc.name = n;
            mc.columnid = tmp->temp_table.next_colid++;
            mc.coltyp = ct;
            mc.cbMax = mx;
            tmp->temp_table.columns.push_back(mc);
            return mc.columnid;
        };
        ULONG c_ord  = add_meta_col("PresentationOrder", JET_coltypLong_, 4);
        ULONG c_name = add_meta_col("ColumnName", JET_coltypText_, 512);
        ULONG c_id   = add_meta_col("ColumnId", JET_coltypLong_, 4);
        ULONG c_typ  = add_meta_col("ColTyp", JET_coltypLong_, 4);
        ULONG c_ctry = add_meta_col("Country", JET_coltypShort_, 2);
        ULONG c_lang = add_meta_col("Langid", JET_coltypShort_, 2);
        ULONG c_cp   = add_meta_col("Cp", JET_coltypShort_, 2);
        ULONG c_coll = add_meta_col("Collate", JET_coltypShort_, 2);
        ULONG c_max  = add_meta_col("cbMax", JET_coltypLong_, 4);
        ULONG c_grb  = add_meta_col("grbit", JET_coltypLong_, 4);
        ULONG c_def  = add_meta_col("Default", JET_coltypBinary_, 255);
        ULONG c_btbl = add_meta_col("BaseTableName", JET_coltypText_, 512);
        ULONG c_bcol = add_meta_col("BaseColumnName", JET_coltypText_, 512);
        ULONG c_defn = add_meta_col("DefinitionName", JET_coltypText_, 512);

        auto push_u32 = [](RowData &r, ULONG cid, ULONG v) {
            BYTE b[4]; memcpy(b, &v, 4);
            r.values[cid].assign(b, b + 4);
        };
        auto push_u16 = [](RowData &r, ULONG cid, WORD v) {
            BYTE b[2]; memcpy(b, &v, 2);
            r.values[cid].assign(b, b + 2);
        };
        auto push_ws = [](RowData &r, ULONG cid, const std::string &s) {
            WCHAR *w = tt_a2w(s.c_str(), -1, 65001);
            if (w) {
                size_t bytes = tt_wcslen(w) * sizeof(WCHAR);
                r.values[cid].assign((const BYTE *)w, (const BYTE *)w + bytes);
                free(w);
            }
        };
        for (size_t i = 0; i < t->columns.size(); i++) {
            const ColumnDef &col = t->columns[i];
            RowData r;
            r.id = tmp->temp_table.next_rowid++;
            push_u32(r, c_ord, (ULONG)i);
            push_ws(r, c_name, col.name);
            push_u32(r, c_id, col.columnid);
            push_u32(r, c_typ, col.coltyp);
            push_u16(r, c_ctry, col.wCountry);
            push_u16(r, c_lang, col.langid);
            push_u16(r, c_cp, col.cp);
            push_u16(r, c_coll, col.wCollate);
            push_u32(r, c_max, col.cbMax);
            push_u32(r, c_grb, col.grbit);
            if (col.has_default) r.values[c_def] = col.default_val;
            push_ws(r, c_btbl, t->name);
            push_ws(r, c_bcol, col.name);
            push_ws(r, c_defn, col.name);
            tmp->temp_table.rows.push_back(std::move(r));
        }
        tmp->row_index = tmp->temp_table.rows.empty() ? -1 : 0;
        ULONG_PTR th = tmp->handle;
        ULONG nrec = (ULONG)tmp->temp_table.rows.size();
        g_cursors[th] = std::move(tmp);

        JET_COLUMNLIST_ list = {};
        list.cbStruct = sizeof(list);
        list.tableid = th;
        list.cRecord = nrec;
        list.columnidPresentationOrder = c_ord;
        list.columnidcolumnname = c_name;
        list.columnidcolumnid = c_id;
        list.columnidcoltyp = c_typ;
        list.columnidCountry = c_ctry;
        list.columnidLangid = c_lang;
        list.columnidCp = c_cp;
        list.columnidCollate = c_coll;
        list.columnidcbMax = c_max;
        list.columnidgrbit = c_grb;
        list.columnidDefault = c_def;
        list.columnidBaseTableName = c_btbl;
        list.columnidBaseColumnName = c_bcol;
        list.columnidDefinitionName = c_defn;
        memcpy(pvResult, &list, sizeof(list));
        return JET_errSuccess;
    }
    return JET_errInvalidParameter;
}

TT_EXPORTS("esent", esent,
    TT_X(JetCreateInstanceW), TT_X(JetCreateInstanceA),
    TT_X(JetSetSystemParameterW), TT_X(JetGetSystemParameterW),
    TT_X(JetInit), TT_X(JetInit2), TT_X(JetTerm), TT_X(JetTerm2),
    TT_X(JetBeginSessionW), TT_X(JetEndSession),
    TT_X(JetCreateDatabaseW), TT_X(JetCreateDatabase2W),
    TT_X(JetAttachDatabaseW), TT_X(JetAttachDatabase2W), TT_X(JetDetachDatabaseW),
    TT_X(JetOpenDatabaseW), TT_X(JetCloseDatabase),
    TT_X(JetCreateTableW), TT_X(JetDeleteTableW), TT_X(JetAddColumnW),
    TT_X(JetOpenTableW), TT_X(JetCloseTable),
    TT_X(JetBeginTransaction), TT_X(JetCommitTransaction), TT_X(JetRollback),
    TT_X(JetPrepareUpdate), TT_X(JetSetColumn), TT_X(JetUpdate), TT_X(JetDelete),
    TT_X(JetMove), TT_X(JetRetrieveColumn), TT_X(JetGetTableColumnInfoW))
