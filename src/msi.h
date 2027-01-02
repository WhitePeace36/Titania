/*
 * Windows Installer (msi.dll, msiexec.exe): internal interfaces shared by
 *   src/msi_db.cpp       compound files, string pool, tables, summary information, the SQL engine
 *   src/msi_api.cpp      MSIHANDLEs; the database, view, record and summary-information API
 *   src/msi_package.cpp  packages: properties, conditions, formatting, directories, features and
 *                        components, the action engine and the standard actions
 *   src/msi_product.cpp  product registration and queries, MsiInstallProduct, msiexec
 * Strings are UTF-16 (std::u16string); WCHAR and char16_t share the representation.
 */
#pragma once
#include "titania.h"
#include "cfb.h"
#include "util/builtin_api.h"
#include "util/reg_name.h"
#include "util/fiber_tls.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
extern __thread bool tt_unwind_ending;
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <stdio.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

typedef std::u16string ustr;

namespace msi {

enum : int { NULLINT = (int)0x80000000 };

/* error codes beyond titania.h */
constexpr UINT E_INSTALL_USEREXIT = 1602;
constexpr UINT E_INSTALL_FAILURE = 1603;
constexpr UINT E_INSTALL_SUSPEND = 1604;
constexpr UINT E_UNKNOWN_PRODUCT = 1605;
constexpr UINT E_UNKNOWN_FEATURE = 1606;
constexpr UINT E_UNKNOWN_COMPONENT = 1607;
constexpr UINT E_UNKNOWN_PROPERTY = 1608;
constexpr UINT E_INVALID_HANDLE_STATE = 1609;
constexpr UINT E_BAD_CONFIGURATION = 1610;
constexpr UINT E_INDEX_ABSENT = 1611;
constexpr UINT E_INSTALL_SOURCE_ABSENT = 1612;
constexpr UINT E_PRODUCT_UNINSTALLED = 1614;
constexpr UINT E_BAD_QUERY_SYNTAX = 1615;
constexpr UINT E_INVALID_FIELD = 1616;
constexpr UINT E_INSTALL_ALREADY_RUNNING = 1618;
constexpr UINT E_INSTALL_PACKAGE_OPEN_FAILED = 1619;
constexpr UINT E_INSTALL_PACKAGE_INVALID = 1620;
constexpr UINT E_INSTALL_UI_FAILURE = 1621;
constexpr UINT E_INSTALL_LOG_FAILURE = 1622;
constexpr UINT E_INSTALL_LANGUAGE_UNSUPPORTED = 1623;
constexpr UINT E_INSTALL_TRANSFORM_FAILURE = 1624;
constexpr UINT E_INSTALL_PACKAGE_REJECTED = 1625;
constexpr UINT E_FUNCTION_NOT_CALLED = 1626;
constexpr UINT E_FUNCTION_FAILED = 1627;
constexpr UINT E_INVALID_TABLE = 1628;
constexpr UINT E_DATATYPE_MISMATCH = 1629;
constexpr UINT E_UNSUPPORTED_TYPE = 1630;
constexpr UINT E_CREATE_FAILED = 1631;
constexpr UINT E_INSTALL_PLATFORM_UNSUPPORTED = 1633;
constexpr UINT E_INSTALL_PACKAGE_VERSION = 1638;
constexpr UINT E_INVALID_COMMAND_LINE = 1639;
constexpr UINT E_SUCCESS_REBOOT_INITIATED = 1641;
constexpr UINT E_SUCCESS_REBOOT_REQUIRED = 3010;
constexpr UINT E_INSTALL_REMOTE_PROHIBITED = 1645;
constexpr UINT E_PATCH_PACKAGE_OPEN_FAILED = 1635;
constexpr UINT E_PATCH_PACKAGE_INVALID = 1636;
constexpr UINT E_PATCH_PACKAGE_UNSUPPORTED = 1637;
constexpr UINT E_PATCH_TARGET_NOT_FOUND = 1642;
constexpr UINT E_UNKNOWN_PATCH = 1647;
constexpr UINT E_PATCH_REMOVAL_DISALLOWED = 1649;
constexpr UINT E_INVALID_DATA = 13;
constexpr UINT E_BAD_FORMAT = 11;
constexpr UINT E_OPEN_FAILED = 110;
constexpr UINT E_NOT_FOUND = 1168;
constexpr UINT E_DIRECTORY = 267;
constexpr UINT E_UNKNOWN_FEATURE_OR_COMPONENT = 1607;

/* column types (_Columns.Type) */
enum : int {
    T_VALID = 0x0100, T_LOCALIZABLE = 0x0200, T_SHORT = 0x0400, T_STRING = 0x0800, T_NULLABLE = 0x1000, T_KEY = 0x2000,
    T_TEMPORARY = 0x4000, T_UNKNOWN = 0x8000,
};
inline bool is_binary(int t) { return (t & ~T_NULLABLE) == (T_STRING | T_VALID); }
inline bool is_string(int t) { return (t & T_STRING) != 0; }

struct Blob {
    std::vector<uint8_t> data;
    bool deleted = false;   /* atomic: set when _Streams row deleted while a fetched Record still holds the Blob */
};

/* a field of a record or a table row */
struct Field {
    enum Kind : uint8_t { NUL, INT, STR, STREAM, STORAGE } k = NUL;
    int i = 0;
    ustr s;
    std::shared_ptr<Blob> blob;
    size_t rpos = 0;            /* MsiRecordReadStream position */
    static Field of(int v) { Field f; if (v != NULLINT) { f.k = INT; f.i = v; } return f; }
    static Field of(const ustr &v) { Field f; if (!v.empty()) { f.k = STR; f.s = v; } return f; }
    bool null() const { return k == NUL; }
    ustr str() const;           /* integers as decimal; streams as "" */
    int integer() const;        /* strings that are integers convert; otherwise NULLINT */
};

/* ------------------------------------------------------------------ handle objects */

enum ObjType { O_DB = 1, O_VIEW, O_RECORD, O_SUMINFO, O_PACKAGE, O_REMOTE /* a handle of the installer, in a custom action server (src/msi_remote.cpp) */, O_PREVIEW, O_TRANSACTION };
struct Obj {
    ObjType type;
    std::atomic<int> refs{1};
    explicit Obj(ObjType t) : type(t) {}
    virtual ~Obj() {}
    virtual void destroy() {}
    void add_ref() { refs.fetch_add(1); }
    [[gnu::noinline, gnu::cold]] static void release_finish(void *p)
    {
        auto *self = static_cast<Obj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, release_finish);
        self->destroy();
        retry.end();
        delete self;
    }
    void release() { if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) release_finish(this); }
};
template <class T> struct Ptr {
    T *p = nullptr;
    Ptr() {}
    explicit Ptr(T *x) : p(x) {}             /* adopts a reference */
    Ptr(const Ptr &o) : p(o.p) { if (p) p->add_ref(); }
    Ptr(Ptr &&o) : p(o.p) { o.p = nullptr; }
    ~Ptr() { if (p) p->release(); }
    Ptr &operator=(Ptr o) { T *t = p; p = o.p; o.p = t; return *this; }
    T *operator->() const { return p; }
    T *get() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
template <class T> Ptr<T> ref(T *x) { if (x) x->add_ref(); return Ptr<T>(x); }

DWORD handle_new(Obj *o);                 /* adds a reference */
Obj *handle_get(DWORD h, ObjType t);      /* referenced; release() when done */
bool handle_close(DWORD h);
UINT handle_close_all();

/* custom action server (msi_remote.cpp): tells the installer that the server's copy of a fetched record is gone */
inline void (*record_host_release)(DWORD host) = nullptr;
struct Record : Obj {
    std::vector<Field> f;                 /* f[0] is field 0 */
    /* where the record came from (MsiViewModify) */
    struct Row *row = nullptr;
    std::shared_ptr<struct Row> row_keep;
    struct Table *table = nullptr;
    std::vector<std::pair<ustr, std::shared_ptr<struct Row>>> join_rows;
    DWORD host = 0;                       /* custom action server: the installer's handle of the fetched record */
    mutable pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    explicit Record(size_t n = 0) : Obj(O_RECORD), f(n + 1) {}
    ~Record() override { if (host && record_host_release) record_host_release(host); pthread_mutex_destroy(&lock); }
    UINT count() const { return (UINT)f.size() - 1; }
    bool in(UINT i) const { return i < f.size(); }
    ustr str(UINT i) const { return in(i) ? f[i].str() : ustr(); }
    int integer(UINT i) const { return in(i) ? f[i].integer() : NULLINT; }
    bool null(UINT i) const { return !in(i) || f[i].null(); }
};

/* ------------------------------------------------------------------ compound files */

/* a compound file read through the one CFB engine (src/cfb.h), mapped from disk or in memory */
struct Storage : cfb::File {
    typedef cfb::Entry Entry;
    const uint8_t *map = nullptr;
    size_t map_size = 0;
    int fd = -1;
    std::unique_ptr<cfb::MemBacking> mem;
    Storage() = default;
    Storage(const Storage &) = delete;
    ~Storage();
    bool open(const char *unix_path);
    bool open_mem(const uint8_t *data, size_t size);   /* a compound file in memory; the caller keeps it alive */
    bool detach();   /* the mapping keeps its bytes when the file changes; false: no memory */
    /* the streams directly below the root: decoded name -> directory index */
    std::vector<uint32_t> root_children() const { return children(0); }
};
struct SubStorageSpec { ustr name; const Storage *src; uint32_t root_idx; };
/* the bytes of a compound file with these root streams (raw, already encoded names) and root CLSID */
bool storage_image(cfb::VecBacking &img, const std::vector<std::pair<ustr, const std::vector<uint8_t> *>> &streams, const uint8_t clsid[16],
                   const std::vector<SubStorageSpec> *substorages = nullptr);
/* ... saved as the file win_path */
bool storage_write(const ustr &win_path, const std::vector<std::pair<ustr, const std::vector<uint8_t> *>> &streams, const uint8_t clsid[16]);
ustr stream_decode(const ustr &enc);
/* a database's or transform's _StringPool and _StringData: id -> string (id 0 is "") */
bool string_pool_decode(const std::vector<uint8_t> &pool, const std::vector<uint8_t> &data, std::vector<ustr> &out, bool &long_refs, UINT &codepage);
ustr stream_encode(const ustr &name, bool table);

/* ------------------------------------------------------------------ tables */

struct Column { ustr name; int type = 0; };
struct Row { std::vector<Field> v; bool temporary = false; };
struct Database;
struct Table {
    ustr name;
    std::vector<Column> cols;
    std::vector<std::shared_ptr<Row>> rows;
    bool temporary = false;     /* CREATE TABLE ... HOLD with only temporary columns, or a table made at run time */
    int hold = 0;
    uint8_t rows_dirty = 0;     /* 1 = add_row/remove_row sort, 2 = DB PK sort */
    mutable std::unordered_map<ustr, std::shared_ptr<Row>> pk_index;
    mutable std::vector<size_t> pk_cols;
    mutable bool pk_cols_built = false;
    mutable bool pk_built = false;
    int col(const ustr &n) const { for (size_t i = 0; i < cols.size(); i++) if (cols[i].name == n) return (int)i; return -1; }
    int nkeys() const { int n = 0; for (auto &c : cols) if (c.type & T_KEY) n++; return n; }
    void invalidate_index() { pk_index.clear(); pk_cols.clear(); pk_cols_built = false; pk_built = false; }
    void mark_dirty(uint8_t kind) { if (kind > rows_dirty) rows_dirty = kind; }
    void ensure_sorted(Database *db = nullptr);
    const std::vector<size_t> &ensure_pk_cols() const;
    void ensure_index() const;
    void add_row(const std::shared_ptr<Row> &r);
    void add_row_bulk(const std::shared_ptr<Row> &r);
    void finish_bulk_rows();
    void unindex_row(const Row &r);
    void remove_row(const std::shared_ptr<Row> &r);
    /* the row with these primary key values (as in r's key fields), or null. Fewer keys than key columns
     * (a transform leaves temporary ones out) scan the rows, passing over those in skip (rows a transform
     * deleted: out of the index, still in rows until it ends) */
    std::shared_ptr<Row> find(const std::vector<Field> &keys, const std::unordered_set<const Row *> *skip = nullptr) const;
    /* no two rows share a primary key (Windows' tables never hold such rows) */
    bool keys_unique() const;
};

struct SummaryInfo;
struct Package;
struct Database : Obj {
    ustr path;                  /* Windows path as opened */
    std::string unix_path, out_path;
    std::string lock_in_key, lock_out_key;
    bool lock_in_write = false;
    int mode = 0;               /* MSIDBOPEN_* */
    /* the files as Windows holds them open: nobody else may write, rename or delete them; read them while they can be
     * written here only with FILE_SHARE_WRITE */
    HANDLE file = nullptr, out_file = nullptr;
    bool read_only = true, committed = false, created_new = false;   /* created_new: deleted at the end without a commit */
    bool dirty = false;         /* there are changes that stay without a commit in DIRECT mode (close_files) */
    bool pkg_attached = false;  /* opened as a package (#hdb): closing does not commit */
    Storage stg;
    UINT codepage = 0;
    bool long_refs = false;
    std::map<ustr, std::unique_ptr<Table>> tables;     /* loaded tables */
    std::vector<ustr> table_order;                       /* persistent table names (_Tables) */
    std::map<ustr, uint32_t> tstream_index;              /* table name -> directory index of its stream */
    std::map<ustr, std::unique_ptr<Table>> virtuals;    /* _Tables, _Columns, _Streams as last built */
    std::vector<ustr> strings;                           /* string pool, id -> string */
    std::unordered_map<ustr, uint32_t> str_ids;          /* live string -> pool id (for Windows ORDER BY / _Tables order) */
    /* streams: decoded name -> directory index (stored) or in-memory data (new or changed) */
    std::map<ustr, uint32_t> stored_streams;
    std::map<ustr, std::shared_ptr<Blob>> new_streams;
    std::map<ustr, std::vector<std::weak_ptr<Blob>>> live_streams;
    std::vector<ustr> deleted_streams;
    /* sub-storages (_Storages): name -> directory index (stored) or in-memory CFB docfile blob (new) */
    std::map<ustr, uint32_t> stored_storages;
    std::map<ustr, std::shared_ptr<Blob>> new_storages;
    std::vector<ustr> deleted_storages;
    /* streams of another compound file (a patch's cabinets): decoded name -> (its database, directory index) */
    struct ExtStream { Ptr<Database> owner; uint32_t idx; };
    std::map<ustr, ExtStream> ext_streams;
    std::shared_ptr<SummaryInfo> suminfo;
    /* a summary stream persisted without properties: Windows cannot read its own stream back (MsiGetSummaryInformation
     * on the database: ERROR_INSTALL_PACKAGE_INVALID, Win11 26100) */
    bool suminfo_unreadable = false;
    bool memory_only = false;   /* synthetic database from MsiOpenPackage("") */
    const Package *pkg_props_owner = nullptr;
    std::function<void(std::vector<std::pair<ustr, ustr>> &)> pkg_props_cb;
    std::map<ustr, std::vector<Column>> columns;        /* _Columns of every persistent table */
    uint8_t clsid[16] = {};
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    Database() : Obj(O_DB) {}
    ~Database() override;

    uint32_t intern(const ustr &s);
    UINT open(const ustr &path, int mode, const ustr &out);
    UINT hold(const ustr &win, bool write);   /* opens file */
    bool save(cfb::VecBacking &img);   /* the database's file (its output file, if it has one) holds img */
    void close_files();   /* others may have the files again (DIRECT changes are saved, what was never committed is deleted) */
    Table *table(const ustr &name);          /* loads on first use; null when it does not exist */
    /* table() builds these anew on each call (freeing the last build); system tables never enter table_order,
       a stored _Property is shadowed (and not committed) while a package is attached */
    static bool system_table(const ustr &n) { return n == u"_Tables" || n == u"_Columns" || n == u"_Streams" || n == u"_Storages"; }
    bool virtual_table(const ustr &n) const { return system_table(n) || (n == u"_Property" && pkg_props_cb) || (n == u"#_FolderCache" && memory_only); }
    bool has_table(const ustr &name) { return table(name) != nullptr; }
    std::shared_ptr<Blob> stream(const ustr &name);    /* decoded name */
    bool stream_exists(const ustr &name);
    bool stream_reader(const ustr &name, std::function<bool(uint64_t, void *, size_t)> &rd, uint64_t &size);
    void set_stream(const ustr &name, std::shared_ptr<Blob> b);
    void delete_stream(const ustr &name);
    std::vector<ustr> stream_names();
    bool storage_exists(const ustr &name);
    void set_storage(const ustr &name, std::shared_ptr<Blob> b);
    void delete_storage(const ustr &name);
    std::vector<ustr> storage_names();
    ustr binary_stream_name(const Table &t, const Row &r) const;
    UINT commit();
    /* run a query: SELECT rows into out (if given); others modify the database */
    UINT run(const ustr &sql, const Record *params, std::vector<Ptr<Record>> *out);
    UINT run_locked(const ustr &sql, const Record *params, std::vector<Ptr<Record>> *out);
};

/* ------------------------------------------------------------------ summary information */

struct SummaryInfo {
    struct Prop { UINT type = 0; int i = 0; uint64_t ft = 0; std::string s; };   /* VT_*: s in the property set's code page */
    std::map<UINT, Prop> props;
    bool load(const std::vector<uint8_t> &d);
    std::vector<uint8_t> save() const;
    ustr str(UINT pid) const;
    int integer(UINT pid, int def = 0) const;
};
struct SumInfoObj : Obj {
    Ptr<Database> db;          /* to write it back: null when it is only read, the database's file is not held for that */
    bool of_package = false;
    std::shared_ptr<SummaryInfo> si;
    UINT updates = 0;
    bool standalone_dirty = false;
    std::string path;           /* opened by path: written back by MsiSummaryInfoPersist */
    SumInfoObj() : Obj(O_SUMINFO) {}
};

/* ------------------------------------------------------------------ SQL */

struct Query;
struct View : Obj {
    Ptr<Database> db;
    std::shared_ptr<Query> q;
    std::vector<Ptr<Record>> results;
    size_t pos = 0;
    bool executed = false;
    int last_error_col = -1;
    UINT last_error = 0;    /* MSIDBERROR */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    View() : Obj(O_VIEW) {}
    ~View() override { pthread_mutex_destroy(&lock); }
};
UINT sql_prepare(Database *db, const ustr &sql, std::shared_ptr<Query> &q);
UINT sql_execute(Database *db, Query &q, const Record *params, std::vector<Ptr<Record>> *out);
UINT sql_execute_locked(Database *db, Query &q, const Record *params, std::vector<Ptr<Record>> *out);
/* column names and type strings of a prepared SELECT ("s72", "I2", ...) */
bool sql_columns(Database *db, Query &q, std::vector<ustr> &names, std::vector<ustr> &types);
bool sql_is_select(const Query &q);
bool sql_single_table(Query &q, Table **t, Database *db);
UINT view_modify(View *v, int mode, Record *rec);
ustr type_string(int type);

/* ------------------------------------------------------------------ strings */
ustr u16(const char *utf8);
std::string u8(const ustr &s);
ustr wz(const WCHAR *s);
inline const WCHAR *wc(const ustr &s) { return (const WCHAR *)s.c_str(); }
ustr ansi_to_u16(const char *s);                 /* CP_ACP */
std::string u16_to_ansi(const ustr &s);
ustr itos(long long v);
bool stoi_strict(const ustr &s, int &v);
ustr upper(const ustr &s);
bool ieq(const ustr &a, const ustr &b);
ustr cp_decode(const std::string &s, UINT cp);
std::string cp_encode(const ustr &s, UINT cp);
/* copy out with MSI buffer semantics (count in characters, without the terminator) */
UINT copy_out_w(const ustr &s, WCHAR *buf, DWORD *len);
UINT copy_out_a(const ustr &s, char *buf, DWORD *len);
UINT copy_out_a_rpc(const ustr &s, char *buf, DWORD *len, bool dbl);
/* bounded NUL-terminated guest string probes */
bool probe_wstr(const WCHAR *s, ustr &out, size_t max_chars = 32768);
bool probe_astr(const char *s, std::string &out, size_t max_chars = 32768);

TT_DEFINE_CACHED_API(api)

struct Package;
/* MsiFormatRecord: [property], [#file], [!file], [$component], [%env], [\x], [~], {groups}; pkg may be null */
ustr format_record(Package *pkg, const Record &rec);
Package *package_of(DWORD h);                 /* referenced; null when h is not a package */
void package_release(Package *p);
Database *package_db(Package *p);


/* ------------------------------------------------------------------ packages */

enum : int { IS_UNKNOWN = -1, IS_INVALIDARG = -2, IS_BADCONFIG = -6, IS_ADVERTISED = 1, IS_ABSENT = 2, IS_LOCAL = 3, IS_SOURCE = 4, IS_DEFAULT = 5 };

struct Dir { ustr parent, target_name, source_name; ustr target, source; bool resolved = false, busy = false; };
struct Feature { ustr parent, directory, title, description; int level = 1, attrs = 0, installed = IS_UNKNOWN, action = IS_UNKNOWN, request = IS_UNKNOWN; };
struct Comp { ustr id, dir, condition, keypath; int attrs = 0, installed = IS_UNKNOWN, action = IS_UNKNOWN, request = IS_UNKNOWN; std::vector<ustr> features; bool enabled = true, unregister = false; };
struct File { ustr key, comp, name, version, lang; int size = 0, attrs = 0, seq = 0; ustr target; };

/* a patch applied to a package (this run's or registered with the product) */
struct PatchInfo {
    ustr code, obsoletes, transforms, source, local, display_name, more_info;
    bool registered = false;
    DWORD uninstallable = 0, state = 1;   /* MSIPATCHSTATE_APPLIED */
};

/* the rollback journal (src/msi_rollback.cpp): undo steps recorded as an installation changes the system */
struct Journal {
    std::vector<std::function<void()>> undo;
    std::set<std::string> seen;              /* values, keys and files recorded already (their first state counts) */
    std::vector<std::string> backups;        /* unix paths of saved files (C:\\Config.Msi), deleted at the end */
    /* the outermost installation's, which nested ones use too: one folder and one list, so one step ends them */
    std::string dir;                         /* the backup folder */
    int lock = -1, list = -1;                /* its lock (flock), held while the installation runs; its list of what belongs where */
    unsigned saved = 0;                      /* number of the next backup */
    typedef std::function<void(const std::set<std::string> &wanted)> Late;
    std::vector<Late> late;                  /* after the commit: folders that only a backup kept from being removed */
    std::set<std::string> wanted;            /* folders that CreateFolders made (the outermost installation's): late leaves them */
    std::vector<Ptr<Obj>> keep;              /* nested packages kept alive while outer journal owns their undo steps */
    Journal *parent = nullptr;               /* the installation this one runs in (RemoveExistingProducts) */
};
extern tt::FiberVal<Journal *> journal;      /* the running action's; null: nothing is recorded */
struct JournalScope {
    Journal *prev;
    explicit JournalScope(Journal *j) : prev(journal.get()) { journal.set(j); }
    ~JournalScope() { journal.set(prev); }
    JournalScope(const JournalScope &) = delete;
    JournalScope &operator=(const JournalScope &) = delete;
};
typedef void *HKEY_;
void rb_reg_key(HKEY_ root, const ustr &key, DWORD view);                     /* before a key is created */
/* before a value is set or deleted, a key tree is deleted. False: what is there cannot be read, so it could not be
 * restored: leave it alone */
bool rb_reg_value(HKEY_ root, const ustr &key, const ustr &name, DWORD view);
bool rb_reg_tree(HKEY_ root, const ustr &key, DWORD view);
/* before a file is written or deleted: saved (keep: copied, else moved away; true when it was moved), or noted as new */
bool rb_file(const ustr &win, bool keep = false);
bool rb_refused();                           /* the last rb_file found no place for a copy of a file that is there: leave that file alone */
void rb_dir_created(const ustr &win);
void rb_dir_removed(const ustr &win);
void rb_dir_retry(const ustr &win, Journal::Late f);   /* a folder that is not empty: f after the commit when a backup is in it */
void rb_dir_wanted(Journal *j, const ustr &win);
void rb_push(std::function<void()> undo);
void rb_replay(Journal &j, Package *log = nullptr);   /* undo everything, newest first (failures go to log's log) */
void rb_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));   /* from an undo step: the replaying package's log */
void rb_commit(Journal &j, Package *owner = nullptr);  /* keep everything (or hand it to the parent installation) */
void rb_sweep(Package *log);                 /* at an installation's start: what installations that died had saved is kept */

struct Package : Obj {
    Ptr<Database> db;
    std::vector<PatchInfo> patches;          /* in the order applied */
    std::vector<ustr> patches_removed;       /* registered patches MSIPATCHREMOVE takes away (codes) */
    std::set<ustr> revert_files;             /* File keys a removed patch changed: written whatever the versions */
    std::set<ustr> patch_gone_comps;         /* components only removed patches added: they go */
    std::set<ustr> patch_gone_files;         /* files only removed patches added (to remaining components): they go */
    std::set<ustr> patch_added_features;     /* features added by a newly applied patch */
    ustr transforms;                         /* the customization transforms applied (TRANSFORMS) */
    std::map<ustr, ustr> props;
    std::map<ustr, Dir> dirs;
    std::map<ustr, Feature> features;
    std::vector<ustr> feature_order;
    std::map<ustr, Comp> comps;
    std::vector<File> files;
    std::map<ustr, size_t> file_index;
    bool cost_initialized = false, costed = false, install_validated = false, dirs_resolved = false, script_mode = false, in_deferred = false, rollback_mode = false, commit_mode = false;
    uint64_t dir_gen = 0;
    std::vector<std::function<UINT()>> script, commit_script;
    std::map<ustr, ustr> deferred_props;     /* CustomActionData, ProductCode, UserSID while a deferred action runs */
    ustr package_path;                       /* Windows path of the database file */
    std::vector<ustr> folders_created;
    Journal rb;                              /* rollback of this run (DisableRollback: rb_off) */
    bool rb_off = false;
    void disable_rollback() { rb_off = true; set_prop(u"RollbackDisabled", u"1"); }
    int seq_depth = 0;                       /* sequences running: MsiSequence/MsiDoAction("INSTALL") inside one nest */
    int script_depth = 0;                    /* the sequence whose InstallInitialize began the script: it commits or rolls back */
    ustr current_action, script_action;      /* the action running / whose script steps run (its ActionStart was sent) */
    std::map<ustr, bool> dir_set;            /* directories whose property was set explicitly (command line, CA, MsiSetTargetPath) */
    int reboot = 0;                          /* 1: at end, 2: now */
    int ui_level = 5;
    bool ui_initialized = false;             /* INSTALLMESSAGE_INITIALIZE was sent; ~Package sends TERMINATE */
    ustr action_name, action_template;       /* cached from INSTALLMESSAGE_ACTIONSTART for ACTIONDATA */
    ustr last_action_rc;                     /* reused field 2 for action start/end INSTALLMESSAGE_INFO */
    std::vector<void *> async_threads;       /* async DLL custom action thread handles */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    struct LogFile {                         /* Package::log's open log (no open/close per line) */
        FILE *fp = nullptr;
        std::string path;
        uint32_t gen = 0;                    /* ui.log_gen it was opened for: MsiEnableLog again reopens it */
        pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
        void close() { tt::SysvScopedLock l(lock); if (fp) { fflush(fp); fclose(fp); fp = nullptr; path.clear(); } }
        ~LogFile() { close(); }
    } log_file;
    Package() : Obj(O_PACKAGE) {}
    void destroy() override;
    ~Package() override;                     /* a journal no sequence ended is kept (its backups go) */

    ustr prop(const ustr &n);
    ustr prop_locked(const ustr &n) const;
    const ustr *prop_ptr_locked(const ustr &n) const;
    void set_prop(const ustr &n, const ustr &v);
    ustr format(const ustr &s);
    int eval_condition(const ustr &cond);    /* MSICONDITION: 0 false, 1 true, 2 none, 3 error */
    int eval_condition_locked(const ustr &cond);
    UINT do_action(const ustr &action);
    UINT sequence(const ustr &table);
    bool resolve_dirs();
    bool refresh_file_targets(uint64_t *req_bytes_out = nullptr);
    ustr target_path(const ustr &dir);
    ustr source_path(const ustr &dir);
    UINT costing();
    void log(const char *fmt, ...) __attribute__((format(printf, 2, 3)));
    int message(int type, Record *rec);      /* MsiProcessMessage */
    bool per_machine();
};

/* create a package for an opened database: properties, system properties, command line */
UINT package_create(Database *db, const ustr &path, const ustr &cmdline, Ptr<Package> &out);
/* "PROP=value PROP2="a b"" -> properties */
bool parse_properties(const ustr &cmdline, std::vector<std::pair<ustr, ustr>> &out);
/* the full install of a package file (MsiInstallProduct) */
[[gnu::noinline]] UINT install_package(const ustr &path, const ustr &cmdline);
/* a run that fails before a package is open, in the log (MsiEnableLog, msiexec /l): returns e */
UINT log_failure(UINT e, const ustr &what);
void send_ui_terminate();

/* UI and logging state (process-wide, as in msi.dll) */
struct UIState {
    int level = 5;          /* INSTALLUILEVEL_DEFAULT */
    void *handler = nullptr; DWORD filter = 0; void *context = nullptr; bool handler_ansi = false;
    void *rec_handler = nullptr; DWORD rec_filter = 0; void *rec_context = nullptr;
    std::string log_path; DWORD log_mode = 0; bool log_append = false;
    uint32_t log_gen = 0;   /* counts MsiEnableLog calls: one may truncate the same path */
};
extern UIState ui;
extern pthread_mutex_t ui_lock;

/* product registration */
ustr squash_guid(const ustr &guid);              /* {12345678-...} -> packed form; "" when invalid */
ustr unsquash_guid(const ustr &packed);
ustr encode_base85_guid(const ustr &guid);       /* {12345678-...} -> 20-char MSI Darwin Base85; "" when invalid */
bool valid_guid(const ustr &g);
void register_product(Package *p);
void register_user(Package *p);
void publish_features(Package *p);
void publish_product(Package *p);
void unregister_product(Package *p);
bool product_registered(const ustr &code, bool *machine = nullptr);
bool product_installed(const ustr &code, bool *machine = nullptr);
bool file_md5_words(const ustr &path, DWORD out[4]);
ustr product_local_package(const ustr &code);
bool package_of_product(const ustr &path, const ustr &code, const ustr &packed_pkgcode, bool strict);
ustr cache_package(const ustr &src);                                 /* a copy under a new name in C:\\windows\\Installer */
ustr product_maintenance_package(const ustr &code, UINT &err);    /* the cached package, else the registered source */
std::vector<ustr> related_products(const ustr &upgrade_code);
int component_registered_state(const ustr &comp_id, const ustr &product, ustr *keypath);
void register_component(Package *p, const Comp &c, const ustr &keypath, bool add);
int component_client_count(const ustr &comp_id, const ustr &except_product);
int feature_registered_state(const ustr &product, const ustr &feature);
ustr user_sid();
/* registry helpers (Windows API through the builtins). view: the WOW64 registry view, KEY_WOW64_64KEY
 * (Windows Installer's own data: its service is 64-bit, so 32- and 64-bit msi clients share it) or
 * KEY_WOW64_32KEY (what a 32-bit component or package writes, see reg_view) */
typedef void *HKEY_;
constexpr DWORD REG_VIEW64 = 0x100, REG_VIEW32 = 0x200;
HKEY_ reg_root(int root);                         /* 0 HKCR, 1 HKCU, 2 HKLM, 3 HKU */
bool reg_set(HKEY_ root, const ustr &key, const ustr &name, DWORD type, const void *data, DWORD size, DWORD view = REG_VIEW64);
bool reg_set_str(HKEY_ root, const ustr &key, const ustr &name, const ustr &v, DWORD view = REG_VIEW64);
bool reg_set_dword(HKEY_ root, const ustr &key, const ustr &name, DWORD v, DWORD view = REG_VIEW64);
/* *err: why the key cannot be read (0 when it is not there) */
bool reg_get_str(HKEY_ root, const ustr &key, const ustr &name, ustr &v, DWORD view = REG_VIEW64, LONG *err = nullptr);
bool reg_key_exists(HKEY_ root, const ustr &key, DWORD view = REG_VIEW64);
/* a Windows Installer system policy (Software\\Policies\\Microsoft\\Windows\\Installer): the user's, else the machine's */
bool installer_policy(const ustr &name, ustr &v);
bool installer_policy_on(const ustr &name);       /* 1 in the machine or the user policy */
void reg_delete_tree(HKEY_ root, const ustr &key, DWORD view = REG_VIEW64);
void reg_delete_value(HKEY_ root, const ustr &key, const ustr &name, DWORD view = REG_VIEW64);
void reg_delete_key(HKEY_ root, const ustr &key, DWORD view = REG_VIEW64);   /* the key only (not recorded) */
/* the names as they are at one moment. *err: why the key cannot be read (0 when it is not there) */
std::vector<ustr> reg_subkeys(HKEY_ root, const ustr &key, DWORD view = REG_VIEW64, LONG *err = nullptr);
bool reg_key_empty(HKEY_ root, const ustr &key, DWORD view = REG_VIEW64);   /* there, readable, no values and no subkeys */
/* the writes above run as the system's own (tt_reg_system) only while a per-machine package's action runs:
 * Windows does those in the installer service after consent; a per-user package's HKLM rows are the
 * caller's own writes and fail unelevated (1406) */
extern tt::FiberVal<int> machine_writes;
struct MachineWrites {
    int prev;
    explicit MachineWrites(bool on) : prev(machine_writes.get()) { machine_writes.set(on); }
    ~MachineWrites() { machine_writes.set(prev); }
    MachineWrites(const MachineWrites &) = delete;
    MachineWrites &operator=(const MachineWrites &) = delete;
};
/* tt_reg_system (titania.h) for a per-machine package's action only; reads too: what a delete or write is based on is
 * read with the same rights, or a list that programs may not read would count as empty */
struct SysWrite {
    bool on = machine_writes.get() != 0;
    SysWrite() { if (on) tt_reg_sys++; }
    ~SysWrite() { if (on) tt_reg_sys--; }
    SysWrite(const SysWrite &) = delete;
    SysWrite &operator=(const SysWrite &) = delete;
};
std::vector<ustr> reg_values(HKEY_ root, const ustr &key, DWORD view = REG_VIEW64, LONG *err = nullptr);
/* whether the package is a 64-bit one (its Template summary property names a 64-bit platform) */
bool package_64bit(Package *p);
/* host paths */
std::string unix_path(const ustr &win);

/* the custom action server (src/msi_remote.cpp). remote_of: the installer's handle when h is a
 * remote handle of that kind (O_DB also takes a session), else 0; the r_* functions make the call
 * in the installer */
DWORD remote_of(DWORD h, ObjType kind);
int ca_server_main(void *rd, void *wr);
bool ca_server_call(Package *p, DWORD hinst, const ustr &dll, const ustr &entry, WORD machine, UINT *result);
UINT r_get_property(DWORD rh, const ustr &name, ustr &v);
UINT r_set_property(DWORD rh, const ustr &name, const ustr &v);
int r_evaluate(DWORD rh, const ustr &c);
UINT r_do_action(DWORD rh, const ustr &act);
UINT r_sequence(DWORD rh, const ustr &t, int mode);
UINT r_get_target(DWORD rh, const ustr &dir, ustr &v, bool source);
UINT r_set_target(DWORD rh, const ustr &dir, const ustr &path);
UINT r_comp_state(DWORD rh, const ustr &c, int *inst, int *act, bool feature);
UINT r_set_state(DWORD rh, const ustr &c, int state, bool feature);
UINT r_install_level(DWORD rh, int level);
UINT r_verify_disk_space(DWORD rh);
BOOL r_get_mode(DWORD rh, int mode);
UINT r_set_mode(DWORD rh, int mode, BOOL on);
WORD r_language(DWORD rh);
int r_process_message(DWORD rh, int type, const Record *rec);
UINT r_feature_cost(DWORD rh, const ustr &f, int tree, int state, int *cost);
DWORD r_active_db(DWORD rh);
UINT r_open_view(DWORD rh, const ustr &sql, DWORD *ph);
UINT r_view_execute(DWORD rh, const Record *params);
UINT r_view_fetch(DWORD rh, DWORD *phrec);
UINT r_view_close(DWORD rh);
UINT r_view_colinfo(DWORD rh, int kind, DWORD *phrec);
UINT r_view_modify(DWORD rh, int mode, Record *rec);
/* custom action server (src/msi_remote.cpp) */
bool remote_client_active();
bool in_custom_action();
extern tt::FiberVal<int> ca_depth;   /* in-process DLL custom action nesting depth (src/msi_package.cpp) */
int r_view_error(DWORD rh, ustr &col);
UINT r_primary_keys(DWORD rh, const ustr &table, DWORD *phrec);
int r_table_persistent(DWORD rh, const ustr &table);
int r_db_state(DWORD rh);
UINT r_db_commit(DWORD rh);
UINT r_format_record(DWORD rh, const Record *rec, ustr &out);
UINT r_suminfo(DWORD rh, UINT updates, DWORD *ph);
UINT r_si_count(DWORD rh, UINT *count);
UINT r_si_get(DWORD rh, UINT pid, UINT *type, int *iv, DWORD ft[2], ustr *s, bool &is_str);
UINT r_si_set(DWORD rh, UINT pid, UINT type, int iv, const DWORD *ft, const ustr *s);
UINT r_si_persist(DWORD rh);

/* transforms (src/msi_patch.cpp). cond: MSITRANSFORM_ERROR_* conditions to suppress */
constexpr const uint8_t CLSID_MSI_PATCH[16] = { 0x86, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
constexpr const uint8_t CLSID_MSI_TRANSFORM[16] = { 0x82, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
UINT transform_apply_file(Database *db, const ustr &path, int cond);
/* TRANSFORMS, registered and new patches (PATCH, MSIPATCHREMOVE) on a package's database before its
 * properties are read; cl: the command-line properties */
UINT package_apply_customizations(Package *p, std::vector<std::pair<ustr, ustr>> &cl);
/* RegisterProduct / product removal: the patches of the product */
/* a patch package: its database (kept open: cabinets are read from it) and summary information */
struct PatchFile {
    Ptr<Database> db;
    ustr path, code, obsoletes, transforms;
    std::vector<ustr> targets;               /* product codes (Template) */
};
UINT patch_open(const ustr &path, PatchFile &pf);    /* 0, E_PATCH_PACKAGE_OPEN_FAILED, E_PATCH_PACKAGE_INVALID */
/* whether the patch applies to a database: its product code is a target and a transform's validation passes */
bool patch_applicable(Database *target, const PatchFile &pf);
/* MsiPatchSequence rows for a product (empty: all rows); attrs 1 = msidbPatchSequenceSupersedeEarlier */
struct PatchSeq { ustr family, seq; int attrs = 0; };
std::vector<PatchSeq> patch_sequence(const PatchFile &pf, const ustr &product = ustr());
bool version_less(const ustr &a, const ustr &b);
/* the product's registered customization transforms and patches (squashed codes in order: code, LocalPackage) */
ustr product_transforms(const ustr &product);
std::vector<std::pair<ustr, ustr>> product_patches(const ustr &product);
std::vector<ustr> split_semicolons(const ustr &s);
void register_patches(Package *p, bool machine);
void unregister_patches(const ustr &product, bool machine, const std::vector<ustr> &only = {});

/* MSI-internal: the last error record of this thread (MsiGetLastErrorRecord) */
void set_last_error_record(int code, const std::vector<ustr> &args);

} // namespace msi
