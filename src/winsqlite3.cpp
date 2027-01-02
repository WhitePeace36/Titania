/*
 * winsqlite3.dll: Windows SQLite 3 builtin (294 REAL-Wine exports).
 *
 * Dynamically loads host libsqlite3.so.0 via dlopen (no link-time -lsqlite3
 * dependency). All non-varargs exports and guest callbacks use Windows
 * __stdcall / ms_abi (WINAPI); varargs exports use CDECL. Every guest
 * callback is wrapped in a SysV-to-WINAPI trampoline, and Windows paths are
 * translated to Unix paths while preserving ":memory:", "", and "file:" URIs.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/file_url.h"
#include "util/read_once.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/url_pct.h"
#include "util/sysv_lock.h"
#include <sys/mman.h>
#include <ctype.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <deque>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

/* ---- Opaque SQLite types and result codes ---- */
struct sqlite3;
struct sqlite3_stmt;
struct sqlite3_value;
struct sqlite3_context;
struct sqlite3_blob;
struct sqlite3_backup;
struct sqlite3_mutex;
struct sqlite3_str;
struct sqlite3_vfs;
struct sqlite3_file;
struct sqlite3_vtab;
struct sqlite3_vtab_cursor;
struct sqlite3_index_info;
struct sqlite3_api_routines;
struct sqlite3_rtree_geometry;
struct sqlite3_rtree_query_info;

using sqlite3_int64 = int64_t;
using sqlite3_uint64 = uint64_t;
using sqlite3_filename = const char *;
using sqlite3_rtree_dbl = double;

constexpr int SQLITE_OK_ = 0;
constexpr int SQLITE_ERROR_ = 1;
constexpr int SQLITE_NOMEM_ = 7;
constexpr int SQLITE_MISUSE_ = 21;

constexpr uintptr_t SQLITE_STATIC_VAL = 0;
constexpr uintptr_t SQLITE_TRANSIENT_VAL = ~(uintptr_t)0;

/* Guest callback typedefs (WINAPI == __stdcall on i386, ms_abi on x64) */
using GuestExecCb = int (WINAPI *)(void *, int, char **, char **);
using GuestDestructor = void (WINAPI *)(void *);
using GuestBusyCb = int (WINAPI *)(void *, int);
using GuestAuthCb = int (WINAPI *)(void *, int, const char *, const char *, const char *, const char *);
using GuestTraceCb = void (WINAPI *)(void *, const char *);
using GuestTraceV2Cb = int (WINAPI *)(unsigned, void *, void *, void *);
using GuestProfileCb = void (WINAPI *)(void *, const char *, sqlite3_uint64);
using GuestCommitCb = int (WINAPI *)(void *);
using GuestRollbackCb = void (WINAPI *)(void *);
using GuestUpdateCb = void (WINAPI *)(void *, int, const char *, const char *, sqlite3_int64);
using GuestProgressCb = int (WINAPI *)(void *);
using GuestWalCb = int (WINAPI *)(void *, sqlite3 *, const char *, int);
using GuestCollNeededCb = void (WINAPI *)(void *, sqlite3 *, int, const char *);
using GuestCollNeeded16Cb = void (WINAPI *)(void *, sqlite3 *, int, const void *);
using GuestCollCmpCb = int (WINAPI *)(void *, int, const void *, int, const void *);
using GuestFuncCb = void (WINAPI *)(sqlite3_context *, int, sqlite3_value **);
using GuestFinalCb = void (WINAPI *)(sqlite3_context *);
using GuestAutoExtCb = int (WINAPI *)(sqlite3 *, char **, const sqlite3_api_routines *);
using GuestMemAlarmCb = void (WINAPI *)(void *, sqlite3_int64, int);
using GuestAutovacCb = unsigned int (WINAPI *)(void *, const char *, unsigned int, unsigned int, unsigned int);
using GuestLogCb = void (WINAPI *)(void *, int, const char *);
using GuestRtreeGeomCb = int (WINAPI *)(sqlite3_rtree_geometry *, int, sqlite3_rtree_dbl *, int *);
using GuestRtreeQueryCb = int (WINAPI *)(sqlite3_rtree_query_info *);

/* Host (SysV) callback typedefs */
using HostDestructor = void (*)(void *);

/* Guest/Host sqlite3_module layout (identical field order, differing calling conv) */
struct GuestSqlite3Module {
    int iVersion;
    int (WINAPI *xCreate)(sqlite3 *, void *, int, const char *const *, sqlite3_vtab **, char **);
    int (WINAPI *xConnect)(sqlite3 *, void *, int, const char *const *, sqlite3_vtab **, char **);
    int (WINAPI *xBestIndex)(sqlite3_vtab *, sqlite3_index_info *);
    int (WINAPI *xDisconnect)(sqlite3_vtab *);
    int (WINAPI *xDestroy)(sqlite3_vtab *);
    int (WINAPI *xOpen)(sqlite3_vtab *, sqlite3_vtab_cursor **);
    int (WINAPI *xClose)(sqlite3_vtab_cursor *);
    int (WINAPI *xFilter)(sqlite3_vtab_cursor *, int, const char *, int, sqlite3_value **);
    int (WINAPI *xNext)(sqlite3_vtab_cursor *);
    int (WINAPI *xEof)(sqlite3_vtab_cursor *);
    int (WINAPI *xColumn)(sqlite3_vtab_cursor *, sqlite3_context *, int);
    int (WINAPI *xRowid)(sqlite3_vtab_cursor *, sqlite3_int64 *);
    int (WINAPI *xUpdate)(sqlite3_vtab *, int, sqlite3_value **, sqlite3_int64 *);
    int (WINAPI *xBegin)(sqlite3_vtab *);
    int (WINAPI *xSync)(sqlite3_vtab *);
    int (WINAPI *xCommit)(sqlite3_vtab *);
    int (WINAPI *xRollback)(sqlite3_vtab *);
    int (WINAPI *xFindFunction)(sqlite3_vtab *, int, const char *, void (WINAPI **)(sqlite3_context *, int, sqlite3_value **), void **);
    int (WINAPI *xRename)(sqlite3_vtab *, const char *);
    int (WINAPI *xSavepoint)(sqlite3_vtab *, int);
    int (WINAPI *xRelease)(sqlite3_vtab *, int);
    int (WINAPI *xRollbackTo)(sqlite3_vtab *, int);
    int (WINAPI *xShadowName)(const char *);
    int (WINAPI *xIntegrity)(sqlite3_vtab *, const char *, const char *, int, char **);
};

struct HostSqlite3Module {
    int iVersion;
    int (*xCreate)(sqlite3 *, void *, int, const char *const *, sqlite3_vtab **, char **);
    int (*xConnect)(sqlite3 *, void *, int, const char *const *, sqlite3_vtab **, char **);
    int (*xBestIndex)(sqlite3_vtab *, sqlite3_index_info *);
    int (*xDisconnect)(sqlite3_vtab *);
    int (*xDestroy)(sqlite3_vtab *);
    int (*xOpen)(sqlite3_vtab *, sqlite3_vtab_cursor **);
    int (*xClose)(sqlite3_vtab_cursor *);
    int (*xFilter)(sqlite3_vtab_cursor *, int, const char *, int, sqlite3_value **);
    int (*xNext)(sqlite3_vtab_cursor *);
    int (*xEof)(sqlite3_vtab_cursor *);
    int (*xColumn)(sqlite3_vtab_cursor *, sqlite3_context *, int);
    int (*xRowid)(sqlite3_vtab_cursor *, sqlite3_int64 *);
    int (*xUpdate)(sqlite3_vtab *, int, sqlite3_value **, sqlite3_int64 *);
    int (*xBegin)(sqlite3_vtab *);
    int (*xSync)(sqlite3_vtab *);
    int (*xCommit)(sqlite3_vtab *);
    int (*xRollback)(sqlite3_vtab *);
    int (*xFindFunction)(sqlite3_vtab *, int, const char *, void (**)(sqlite3_context *, int, sqlite3_value **), void **);
    int (*xRename)(sqlite3_vtab *, const char *);
    int (*xSavepoint)(sqlite3_vtab *, int);
    int (*xRelease)(sqlite3_vtab *, int);
    int (*xRollbackTo)(sqlite3_vtab *, int);
    int (*xShadowName)(const char *);
    int (*xIntegrity)(sqlite3_vtab *, const char *, const char *, int, char **);
};

/* ---- Exported data variables ---- */
#ifdef __x86_64__
char g_sqlite3_version[64] = "3.45.0";
char *g_sqlite3_data_directory = nullptr;
char *g_sqlite3_temp_directory = nullptr;
int g_sqlite3_fts3_may_be_corrupt = 0;
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct Sqlite3LowData {
    char version[64];
    char *data_directory;
    char *temp_directory;
    int fts3_may_be_corrupt;
};
static Sqlite3LowData *g_sqlite3_low = nullptr;
static Sqlite3LowData *sqlite3_low_data(void)
{
    Sqlite3LowData *cur = __atomic_load_n(&g_sqlite3_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<Sqlite3LowData *>(tt_low_data_alloc(sizeof(Sqlite3LowData), alignof(Sqlite3LowData)));
    if (!p) return nullptr;
    memset(p, 0, sizeof(*p));
    memcpy(p->version, "3.45.0", 7);
    Sqlite3LowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_sqlite3_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

/* ---- Host libsqlite3.so.0 dynamic function table ---- */
struct HostSqlite {
    void *dl = nullptr;
    char **host_temp_directory = nullptr;
    char **host_data_directory = nullptr;

    int (*aggregate_count)(sqlite3_context *) = nullptr;
    int (*auto_extension)(void (*)(void)) = nullptr;
    int (*autovacuum_pages)(sqlite3 *, unsigned int (*)(void *, const char *, unsigned int, unsigned int, unsigned int), void *, HostDestructor) = nullptr;
    int (*backup_finish)(sqlite3_backup *) = nullptr;
    sqlite3_backup *(*backup_init)(sqlite3 *, const char *, sqlite3 *, const char *) = nullptr;
    int (*backup_pagecount)(sqlite3_backup *) = nullptr;
    int (*backup_remaining)(sqlite3_backup *) = nullptr;
    int (*backup_step)(sqlite3_backup *, int) = nullptr;
    int (*bind_blob)(sqlite3_stmt *, int, const void *, int, HostDestructor) = nullptr;
    int (*bind_blob64)(sqlite3_stmt *, int, const void *, sqlite3_uint64, HostDestructor) = nullptr;
    int (*bind_double)(sqlite3_stmt *, int, double) = nullptr;
    int (*bind_int)(sqlite3_stmt *, int, int) = nullptr;
    int (*bind_int64)(sqlite3_stmt *, int, sqlite3_int64) = nullptr;
    int (*bind_null)(sqlite3_stmt *, int) = nullptr;
    int (*bind_parameter_count)(sqlite3_stmt *) = nullptr;
    int (*bind_parameter_index)(sqlite3_stmt *, const char *) = nullptr;
    const char *(*bind_parameter_name)(sqlite3_stmt *, int) = nullptr;
    int (*bind_pointer)(sqlite3_stmt *, int, void *, const char *, HostDestructor) = nullptr;
    int (*bind_text)(sqlite3_stmt *, int, const char *, int, HostDestructor) = nullptr;
    int (*bind_text16)(sqlite3_stmt *, int, const void *, int, HostDestructor) = nullptr;
    int (*bind_text64)(sqlite3_stmt *, int, const char *, sqlite3_uint64, HostDestructor, unsigned char) = nullptr;
    int (*bind_value)(sqlite3_stmt *, int, const sqlite3_value *) = nullptr;
    int (*bind_zeroblob)(sqlite3_stmt *, int, int) = nullptr;
    int (*bind_zeroblob64)(sqlite3_stmt *, int, sqlite3_uint64) = nullptr;
    int (*blob_bytes)(sqlite3_blob *) = nullptr;
    int (*blob_close)(sqlite3_blob *) = nullptr;
    int (*blob_open)(sqlite3 *, const char *, const char *, const char *, sqlite3_int64, int, sqlite3_blob **) = nullptr;
    int (*blob_read)(sqlite3_blob *, void *, int, int) = nullptr;
    int (*blob_reopen)(sqlite3_blob *, sqlite3_int64) = nullptr;
    int (*blob_write)(sqlite3_blob *, const void *, int, int) = nullptr;
    int (*busy_handler)(sqlite3 *, int (*)(void *, int), void *) = nullptr;
    int (*busy_timeout)(sqlite3 *, int) = nullptr;
    int (*cancel_auto_extension)(void (*)(void)) = nullptr;
    int (*changes)(sqlite3 *) = nullptr;
    sqlite3_int64 (*changes64)(sqlite3 *) = nullptr;
    int (*clear_bindings)(sqlite3_stmt *) = nullptr;
    int (*close)(sqlite3 *) = nullptr;
    int (*close_v2)(sqlite3 *) = nullptr;
    int (*collation_needed)(sqlite3 *, void *, void (*)(void *, sqlite3 *, int, const char *)) = nullptr;
    int (*collation_needed16)(sqlite3 *, void *, void (*)(void *, sqlite3 *, int, const void *)) = nullptr;
    const void *(*column_blob)(sqlite3_stmt *, int) = nullptr;
    int (*column_bytes)(sqlite3_stmt *, int) = nullptr;
    int (*column_bytes16)(sqlite3_stmt *, int) = nullptr;
    int (*column_count)(sqlite3_stmt *) = nullptr;
    const char *(*column_database_name)(sqlite3_stmt *, int) = nullptr;
    const void *(*column_database_name16)(sqlite3_stmt *, int) = nullptr;
    const char *(*column_decltype)(sqlite3_stmt *, int) = nullptr;
    const void *(*column_decltype16)(sqlite3_stmt *, int) = nullptr;
    double (*column_double)(sqlite3_stmt *, int) = nullptr;
    int (*column_int)(sqlite3_stmt *, int) = nullptr;
    sqlite3_int64 (*column_int64)(sqlite3_stmt *, int) = nullptr;
    const char *(*column_name)(sqlite3_stmt *, int) = nullptr;
    const void *(*column_name16)(sqlite3_stmt *, int) = nullptr;
    const char *(*column_origin_name)(sqlite3_stmt *, int) = nullptr;
    const void *(*column_origin_name16)(sqlite3_stmt *, int) = nullptr;
    const char *(*column_table_name)(sqlite3_stmt *, int) = nullptr;
    const void *(*column_table_name16)(sqlite3_stmt *, int) = nullptr;
    const unsigned char *(*column_text)(sqlite3_stmt *, int) = nullptr;
    const void *(*column_text16)(sqlite3_stmt *, int) = nullptr;
    int (*column_type)(sqlite3_stmt *, int) = nullptr;
    sqlite3_value *(*column_value)(sqlite3_stmt *, int) = nullptr;
    void *(*commit_hook)(sqlite3 *, int (*)(void *), void *) = nullptr;
    const char *(*compileoption_get)(int) = nullptr;
    int (*compileoption_used)(const char *) = nullptr;
    int (*complete)(const char *) = nullptr;
    int (*complete16)(const void *) = nullptr;
    int (*config)(int, ...) = nullptr;
    sqlite3 *(*context_db_handle)(sqlite3_context *) = nullptr;
    int (*create_collation)(sqlite3 *, const char *, int, void *, int (*)(void *, int, const void *, int, const void *)) = nullptr;
    int (*create_collation16)(sqlite3 *, const void *, int, void *, int (*)(void *, int, const void *, int, const void *)) = nullptr;
    int (*create_collation_v2)(sqlite3 *, const char *, int, void *, int (*)(void *, int, const void *, int, const void *), HostDestructor) = nullptr;
    sqlite3_filename (*create_filename)(const char *, const char *, const char *, int, const char **) = nullptr;
    int (*create_function)(sqlite3 *, const char *, int, int, void *, void (*)(sqlite3_context *, int, sqlite3_value **), void (*)(sqlite3_context *, int, sqlite3_value **), void (*)(sqlite3_context *)) = nullptr;
    int (*create_function16)(sqlite3 *, const void *, int, int, void *, void (*)(sqlite3_context *, int, sqlite3_value **), void (*)(sqlite3_context *, int, sqlite3_value **), void (*)(sqlite3_context *)) = nullptr;
    int (*create_function_v2)(sqlite3 *, const char *, int, int, void *, void (*)(sqlite3_context *, int, sqlite3_value **), void (*)(sqlite3_context *, int, sqlite3_value **), void (*)(sqlite3_context *), HostDestructor) = nullptr;
    int (*create_module)(sqlite3 *, const char *, const HostSqlite3Module *, void *) = nullptr;
    int (*create_module_v2)(sqlite3 *, const char *, const HostSqlite3Module *, void *, HostDestructor) = nullptr;
    int (*create_window_function)(sqlite3 *, const char *, int, int, void *, void (*)(sqlite3_context *, int, sqlite3_value **), void (*)(sqlite3_context *), void (*)(sqlite3_context *), void (*)(sqlite3_context *, int, sqlite3_value **), HostDestructor) = nullptr;
    int (*data_count)(sqlite3_stmt *) = nullptr;
    sqlite3_file *(*database_file_object)(const char *) = nullptr;
    int (*db_cacheflush)(sqlite3 *) = nullptr;
    int (*db_config)(sqlite3 *, int, ...) = nullptr;
    sqlite3_filename (*db_filename)(sqlite3 *, const char *) = nullptr;
    sqlite3 *(*db_handle)(sqlite3_stmt *) = nullptr;
    sqlite3_mutex *(*db_mutex)(sqlite3 *) = nullptr;
    const char *(*db_name)(sqlite3 *, int) = nullptr;
    int (*db_readonly)(sqlite3 *, const char *) = nullptr;
    int (*db_release_memory)(sqlite3 *) = nullptr;
    int (*db_status)(sqlite3 *, int, int *, int *, int) = nullptr;
    int (*db_status64)(sqlite3 *, int, sqlite3_int64 *, sqlite3_int64 *, int) = nullptr;
    int (*declare_vtab)(sqlite3 *, const char *) = nullptr;
    int (*deserialize)(sqlite3 *, const char *, unsigned char *, sqlite3_int64, sqlite3_int64, unsigned) = nullptr;
    int (*drop_modules)(sqlite3 *, const char **) = nullptr;
    int (*enable_load_extension)(sqlite3 *, int) = nullptr;
    int (*enable_shared_cache)(int) = nullptr;
    int (*errcode)(sqlite3 *) = nullptr;
    const char *(*errmsg)(sqlite3 *) = nullptr;
    const void *(*errmsg16)(sqlite3 *) = nullptr;
    int (*error_offset)(sqlite3 *) = nullptr;
    const char *(*errstr)(int) = nullptr;
    int (*exec)(sqlite3 *, const char *, int (*)(void *, int, char **, char **), void *, char **) = nullptr;
    char *(*expanded_sql)(sqlite3_stmt *) = nullptr;
    int (*expired)(sqlite3_stmt *) = nullptr;
    int (*extended_errcode)(sqlite3 *) = nullptr;
    int (*extended_result_codes)(sqlite3 *, int) = nullptr;
    int (*file_control)(sqlite3 *, const char *, int, void *) = nullptr;
    const char *(*filename_database)(sqlite3_filename) = nullptr;
    const char *(*filename_journal)(sqlite3_filename) = nullptr;
    const char *(*filename_wal)(sqlite3_filename) = nullptr;
    int (*finalize)(sqlite3_stmt *) = nullptr;
    void (*free_fn)(void *) = nullptr;
    void (*free_filename)(sqlite3_filename) = nullptr;
    void (*free_table)(char **) = nullptr;
    int (*get_autocommit)(sqlite3 *) = nullptr;
    void *(*get_auxdata)(sqlite3_context *, int) = nullptr;
    void *(*get_clientdata)(sqlite3 *, const char *) = nullptr;
    int (*get_table)(sqlite3 *, const char *, char ***, int *, int *, char **) = nullptr;
    int (*global_recover)(void) = nullptr;
    sqlite3_int64 (*hard_heap_limit64)(sqlite3_int64) = nullptr;
    int (*initialize)(void) = nullptr;
    void (*interrupt)(sqlite3 *) = nullptr;
    int (*is_interrupted)(sqlite3 *) = nullptr;
    int (*keyword_check)(const char *, int) = nullptr;
    int (*keyword_count)(void) = nullptr;
    int (*keyword_name)(int, const char **, int *) = nullptr;
    sqlite3_int64 (*last_insert_rowid)(sqlite3 *) = nullptr;
    const char *(*libversion)(void) = nullptr;
    int (*libversion_number)(void) = nullptr;
    int (*limit)(sqlite3 *, int, int) = nullptr;
    int (*load_extension)(sqlite3 *, const char *, const char *, char **) = nullptr;
    void (*log)(int, const char *, ...) = nullptr;
    void *(*malloc_fn)(int) = nullptr;
    void *(*malloc64)(sqlite3_uint64) = nullptr;
    int (*memory_alarm)(void (*)(void *, sqlite3_int64, int), void *, sqlite3_int64) = nullptr;
    sqlite3_int64 (*memory_highwater)(int) = nullptr;
    sqlite3_int64 (*memory_used)(void) = nullptr;
    sqlite3_uint64 (*msize)(void *) = nullptr;
    sqlite3_mutex *(*mutex_alloc)(int) = nullptr;
    void (*mutex_enter)(sqlite3_mutex *) = nullptr;
    void (*mutex_free)(sqlite3_mutex *) = nullptr;
    void (*mutex_leave)(sqlite3_mutex *) = nullptr;
    int (*mutex_try)(sqlite3_mutex *) = nullptr;
    sqlite3_stmt *(*next_stmt)(sqlite3 *, sqlite3_stmt *) = nullptr;
    int (*open)(const char *, sqlite3 **) = nullptr;
    int (*open16)(const void *, sqlite3 **) = nullptr;
    int (*open_v2)(const char *, sqlite3 **, int, const char *) = nullptr;
    int (*os_end)(void) = nullptr;
    int (*os_init)(void) = nullptr;
    int (*overload_function)(sqlite3 *, const char *, int) = nullptr;
    int (*prepare)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **) = nullptr;
    int (*prepare16)(sqlite3 *, const void *, int, sqlite3_stmt **, const void **) = nullptr;
    int (*prepare16_v2)(sqlite3 *, const void *, int, sqlite3_stmt **, const void **) = nullptr;
    int (*prepare16_v3)(sqlite3 *, const void *, int, unsigned int, sqlite3_stmt **, const void **) = nullptr;
    int (*prepare_v2)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **) = nullptr;
    int (*prepare_v3)(sqlite3 *, const char *, int, unsigned int, sqlite3_stmt **, const char **) = nullptr;
    void *(*profile)(sqlite3 *, void (*)(void *, const char *, sqlite3_uint64), void *) = nullptr;
    void (*progress_handler)(sqlite3 *, int, int (*)(void *), void *) = nullptr;
    void (*randomness)(int, void *) = nullptr;
    void *(*realloc_fn)(void *, int) = nullptr;
    void *(*realloc64)(void *, sqlite3_uint64) = nullptr;
    int (*release_memory)(int) = nullptr;
    int (*reset)(sqlite3_stmt *) = nullptr;
    void (*reset_auto_extension)(void) = nullptr;
    void (*result_blob)(sqlite3_context *, const void *, int, HostDestructor) = nullptr;
    void (*result_blob64)(sqlite3_context *, const void *, sqlite3_uint64, HostDestructor) = nullptr;
    void (*result_double)(sqlite3_context *, double) = nullptr;
    void (*result_error)(sqlite3_context *, const char *, int) = nullptr;
    void (*result_error16)(sqlite3_context *, const void *, int) = nullptr;
    void (*result_error_code)(sqlite3_context *, int) = nullptr;
    void (*result_error_nomem)(sqlite3_context *) = nullptr;
    void (*result_error_toobig)(sqlite3_context *) = nullptr;
    void (*result_int)(sqlite3_context *, int) = nullptr;
    void (*result_int64)(sqlite3_context *, sqlite3_int64) = nullptr;
    void (*result_null)(sqlite3_context *) = nullptr;
    void (*result_pointer)(sqlite3_context *, void *, const char *, HostDestructor) = nullptr;
    void (*result_subtype)(sqlite3_context *, unsigned int) = nullptr;
    void (*result_text)(sqlite3_context *, const char *, int, HostDestructor) = nullptr;
    void (*result_text16)(sqlite3_context *, const void *, int, HostDestructor) = nullptr;
    void (*result_text16be)(sqlite3_context *, const void *, int, HostDestructor) = nullptr;
    void (*result_text16le)(sqlite3_context *, const void *, int, HostDestructor) = nullptr;
    void (*result_text64)(sqlite3_context *, const char *, sqlite3_uint64, HostDestructor, unsigned char) = nullptr;
    void (*result_value)(sqlite3_context *, sqlite3_value *) = nullptr;
    void (*result_zeroblob)(sqlite3_context *, int) = nullptr;
    int (*result_zeroblob64)(sqlite3_context *, sqlite3_uint64) = nullptr;
    void *(*rollback_hook)(sqlite3 *, void (*)(void *), void *) = nullptr;
    int (*rtree_geometry_callback)(sqlite3 *, const char *, int (*)(sqlite3_rtree_geometry *, int, sqlite3_rtree_dbl *, int *), void *) = nullptr;
    int (*rtree_query_callback)(sqlite3 *, const char *, int (*)(sqlite3_rtree_query_info *), void *, HostDestructor) = nullptr;
    unsigned char *(*serialize)(sqlite3 *, const char *, sqlite3_int64 *, unsigned int) = nullptr;
    int (*set_authorizer)(sqlite3 *, int (*)(void *, int, const char *, const char *, const char *, const char *), void *) = nullptr;
    void (*set_auxdata)(sqlite3_context *, int, void *, HostDestructor) = nullptr;
    int (*set_clientdata)(sqlite3 *, const char *, void *, HostDestructor) = nullptr;
    int (*set_errmsg)(sqlite3 *, int, const char *) = nullptr;
    void (*set_last_insert_rowid)(sqlite3 *, sqlite3_int64) = nullptr;
    int (*setlk_timeout)(sqlite3 *, int, int) = nullptr;
    int (*shutdown)(void) = nullptr;
    int (*sleep)(int) = nullptr;
    void (*soft_heap_limit)(int) = nullptr;
    sqlite3_int64 (*soft_heap_limit64)(sqlite3_int64) = nullptr;
    const char *(*sourceid)(void) = nullptr;
    const char *(*sql)(sqlite3_stmt *) = nullptr;
    int (*status)(int, int *, int *, int) = nullptr;
    int (*status64)(int, sqlite3_int64 *, sqlite3_int64 *, int) = nullptr;
    int (*step)(sqlite3_stmt *) = nullptr;
    int (*stmt_busy)(sqlite3_stmt *) = nullptr;
    int (*stmt_explain)(sqlite3_stmt *, int) = nullptr;
    int (*stmt_isexplain)(sqlite3_stmt *) = nullptr;
    int (*stmt_readonly)(sqlite3_stmt *) = nullptr;
    int (*stmt_status)(sqlite3_stmt *, int, int) = nullptr;
    void (*str_append)(sqlite3_str *, const char *, int) = nullptr;
    void (*str_appendall)(sqlite3_str *, const char *) = nullptr;
    void (*str_appendchar)(sqlite3_str *, int, char) = nullptr;
    int (*str_errcode)(sqlite3_str *) = nullptr;
    char *(*str_finish)(sqlite3_str *) = nullptr;
    int (*str_length)(sqlite3_str *) = nullptr;
    sqlite3_str *(*str_new)(sqlite3 *) = nullptr;
    void (*str_reset)(sqlite3_str *) = nullptr;
    char *(*str_value)(sqlite3_str *) = nullptr;
    int (*strglob)(const char *, const char *) = nullptr;
    int (*stricmp)(const char *, const char *) = nullptr;
    int (*strlike)(const char *, const char *, unsigned int) = nullptr;
    int (*strnicmp)(const char *, const char *, int) = nullptr;
    int (*system_errno)(sqlite3 *) = nullptr;
    int (*table_column_metadata)(sqlite3 *, const char *, const char *, const char *, const char **, const char **, int *, int *, int *) = nullptr;
    int (*test_control)(int, ...) = nullptr;
    void (*thread_cleanup)(void) = nullptr;
    int (*threadsafe)(void) = nullptr;
    int (*total_changes)(sqlite3 *) = nullptr;
    sqlite3_int64 (*total_changes64)(sqlite3 *) = nullptr;
    void *(*trace)(sqlite3 *, void (*)(void *, const char *), void *) = nullptr;
    int (*trace_v2)(sqlite3 *, unsigned, int (*)(unsigned, void *, void *, void *), void *) = nullptr;
    int (*transfer_bindings)(sqlite3_stmt *, sqlite3_stmt *) = nullptr;
    int (*txn_state)(sqlite3 *, const char *) = nullptr;
    void *(*update_hook)(sqlite3 *, void (*)(void *, int, const char *, const char *, sqlite3_int64), void *) = nullptr;
    int (*uri_boolean)(sqlite3_filename, const char *, int) = nullptr;
    sqlite3_int64 (*uri_int64)(sqlite3_filename, const char *, sqlite3_int64) = nullptr;
    const char *(*uri_key)(sqlite3_filename, int) = nullptr;
    const char *(*uri_parameter)(sqlite3_filename, const char *) = nullptr;
    void *(*user_data)(sqlite3_context *) = nullptr;
    const void *(*value_blob)(sqlite3_value *) = nullptr;
    int (*value_bytes)(sqlite3_value *) = nullptr;
    int (*value_bytes16)(sqlite3_value *) = nullptr;
    double (*value_double)(sqlite3_value *) = nullptr;
    sqlite3_value *(*value_dup)(const sqlite3_value *) = nullptr;
    int (*value_encoding)(sqlite3_value *) = nullptr;
    void (*value_free)(sqlite3_value *) = nullptr;
    int (*value_frombind)(sqlite3_value *) = nullptr;
    int (*value_int)(sqlite3_value *) = nullptr;
    sqlite3_int64 (*value_int64)(sqlite3_value *) = nullptr;
    int (*value_nochange)(sqlite3_value *) = nullptr;
    int (*value_numeric_type)(sqlite3_value *) = nullptr;
    void *(*value_pointer)(sqlite3_value *, const char *) = nullptr;
    unsigned int (*value_subtype)(sqlite3_value *) = nullptr;
    const unsigned char *(*value_text)(sqlite3_value *) = nullptr;
    const void *(*value_text16)(sqlite3_value *) = nullptr;
    const void *(*value_text16be)(sqlite3_value *) = nullptr;
    const void *(*value_text16le)(sqlite3_value *) = nullptr;
    int (*value_type)(sqlite3_value *) = nullptr;
    sqlite3_vfs *(*vfs_find)(const char *) = nullptr;
    int (*vfs_register)(sqlite3_vfs *, int) = nullptr;
    int (*vfs_unregister)(sqlite3_vfs *) = nullptr;
    const char *(*vtab_collation)(sqlite3_index_info *, int) = nullptr;
    int (*vtab_config)(sqlite3 *, int, ...) = nullptr;
    int (*vtab_distinct)(sqlite3_index_info *) = nullptr;
    int (*vtab_in)(sqlite3_index_info *, int, int) = nullptr;
    int (*vtab_in_first)(sqlite3_value *, sqlite3_value **) = nullptr;
    int (*vtab_in_next)(sqlite3_value *, sqlite3_value **) = nullptr;
    int (*vtab_nochange)(sqlite3_context *) = nullptr;
    int (*vtab_on_conflict)(sqlite3 *) = nullptr;
    int (*vtab_rhs_value)(sqlite3_index_info *, int, sqlite3_value **) = nullptr;
    int (*wal_autocheckpoint)(sqlite3 *, int) = nullptr;
    int (*wal_checkpoint)(sqlite3 *, const char *) = nullptr;
    int (*wal_checkpoint_v2)(sqlite3 *, const char *, int, int *, int *) = nullptr;
    void *(*wal_hook)(sqlite3 *, int (*)(void *, sqlite3 *, const char *, int), void *) = nullptr;
};

HostSqlite g_sq;
pthread_once_t g_sq_once = PTHREAD_ONCE_INIT;

#ifndef __x86_64__
/* Non-LAA i386 guest-accessible (< 2 GiB) allocator for host libsqlite3.so via SQLITE_CONFIG_MALLOC */
struct SqMemMethods {
    void *(*xMalloc)(int);
    void (*xFree)(void *);
    void *(*xRealloc)(void *, int);
    int (*xSize)(void *);
    int (*xRoundup)(int);
    int (*xInit)(void *);
    void (*xShutdown)(void *);
    void *pAppData;
};
struct SqMemHdr {
    int size;
    int pad;
    uint64_t align_pad;
};
static_assert(sizeof(SqMemHdr) == 16, "16-byte alignment for SQLite allocations");
static int sq_mem_roundup(int n)
{
    if (n <= 0) return 8;
    if (n > INT_MAX - 7) return n;
    return (n + 7) & ~7;
}
static void *sq_mem_malloc(int n)
{
    if (n <= 0) return nullptr;
    int r = sq_mem_roundup(n);
    auto *h = static_cast<SqMemHdr *>(tt_heap_alloc(sizeof(SqMemHdr) + static_cast<size_t>(r), false));
    if (!h) return nullptr;
    h->size = r;
    return h + 1;
}
static void sq_mem_free(void *p)
{
    if (!p) return;
    tt_heap_free(static_cast<SqMemHdr *>(p) - 1);
}
static int sq_mem_size(void *p)
{
    if (!p) return 0;
    return (static_cast<SqMemHdr *>(p) - 1)->size;
}
static void *sq_mem_realloc(void *p, int n)
{
    if (!p) return sq_mem_malloc(n);
    if (n <= 0) { sq_mem_free(p); return nullptr; }
    int r = sq_mem_roundup(n);
    auto *h = static_cast<SqMemHdr *>(tt_heap_realloc(static_cast<SqMemHdr *>(p) - 1, sizeof(SqMemHdr) + static_cast<size_t>(r), false));
    if (!h) return nullptr;
    h->size = r;
    return h + 1;
}
static int sq_mem_init(void *) { return SQLITE_OK_; }
static void sq_mem_shutdown(void *) {}
static SqMemMethods g_sq_mem_methods = {
    sq_mem_malloc, sq_mem_free, sq_mem_realloc, sq_mem_size, sq_mem_roundup, sq_mem_init, sq_mem_shutdown, nullptr
};
#endif

template <typename Fn>
static void load_sym(void *dl, Fn &dst, const char *name)
{
    dst = reinterpret_cast<Fn>(dlsym(dl, name));
}

static void init_host_sqlite_once(void)
{
    void *dl = dlopen("libsqlite3.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!dl) dl = dlopen("libsqlite3.so", RTLD_LAZY | RTLD_LOCAL);
    if (!dl) {
        TT_TRACE("winsqlite3: host libsqlite3.so.0 not available (%s)\n", dlerror());
        return;
    }
    g_sq.dl = dl;
    g_sq.host_temp_directory = static_cast<char **>(dlsym(dl, "sqlite3_temp_directory"));
    g_sq.host_data_directory = static_cast<char **>(dlsym(dl, "sqlite3_data_directory"));

#define S(x) load_sym(dl, g_sq.x, "sqlite3_" #x)
    S(aggregate_count); S(auto_extension); S(autovacuum_pages);
    S(backup_finish); S(backup_init); S(backup_pagecount); S(backup_remaining); S(backup_step);
    S(bind_blob); S(bind_blob64); S(bind_double); S(bind_int); S(bind_int64); S(bind_null);
    S(bind_parameter_count); S(bind_parameter_index); S(bind_parameter_name); S(bind_pointer);
    S(bind_text); S(bind_text16); S(bind_text64); S(bind_value); S(bind_zeroblob); S(bind_zeroblob64);
    S(blob_bytes); S(blob_close); S(blob_open); S(blob_read); S(blob_reopen); S(blob_write);
    S(busy_handler); S(busy_timeout); S(cancel_auto_extension);
    S(changes); S(changes64); S(clear_bindings); S(close); S(close_v2);
    S(collation_needed); S(collation_needed16);
    S(column_blob); S(column_bytes); S(column_bytes16); S(column_count);
    S(column_database_name); S(column_database_name16); S(column_decltype); S(column_decltype16);
    S(column_double); S(column_int); S(column_int64); S(column_name); S(column_name16);
    S(column_origin_name); S(column_origin_name16); S(column_table_name); S(column_table_name16);
    S(column_text); S(column_text16); S(column_type); S(column_value);
    S(commit_hook); S(compileoption_get); S(compileoption_used); S(complete); S(complete16);
    S(config); S(context_db_handle);
    S(create_collation); S(create_collation16); S(create_collation_v2); S(create_filename);
    S(create_function); S(create_function16); S(create_function_v2);
    S(create_module); S(create_module_v2); S(create_window_function);
    S(data_count); S(database_file_object); S(db_cacheflush); S(db_config);
    S(db_filename); S(db_handle); S(db_mutex); S(db_name); S(db_readonly); S(db_release_memory);
    S(db_status); S(db_status64); S(declare_vtab); S(deserialize); S(drop_modules);
    S(enable_load_extension); S(enable_shared_cache);
    S(errcode); S(errmsg); S(errmsg16); S(error_offset); S(errstr);
    S(exec); S(expanded_sql); S(expired); S(extended_errcode); S(extended_result_codes);
    S(file_control); S(filename_database); S(filename_journal); S(filename_wal); S(finalize);
    load_sym(dl, g_sq.free_fn, "sqlite3_free");
    S(free_filename); S(free_table);
    S(get_autocommit); S(get_auxdata); S(get_clientdata); S(get_table); S(global_recover);
    S(hard_heap_limit64); S(initialize); S(interrupt); S(is_interrupted);
    S(keyword_check); S(keyword_count); S(keyword_name);
    S(last_insert_rowid); S(libversion); S(libversion_number); S(limit); S(load_extension); S(log);
    load_sym(dl, g_sq.malloc_fn, "sqlite3_malloc");
    S(malloc64); S(memory_alarm); S(memory_highwater); S(memory_used); S(msize);
    S(mutex_alloc); S(mutex_enter); S(mutex_free); S(mutex_leave); S(mutex_try);
    S(next_stmt); S(open); S(open16); S(open_v2); S(os_end); S(os_init); S(overload_function);
    S(prepare); S(prepare16); S(prepare16_v2); S(prepare16_v3); S(prepare_v2); S(prepare_v3);
    S(profile); S(progress_handler); S(randomness);
    load_sym(dl, g_sq.realloc_fn, "sqlite3_realloc");
    S(realloc64); S(release_memory); S(reset); S(reset_auto_extension);
    S(result_blob); S(result_blob64); S(result_double); S(result_error); S(result_error16);
    S(result_error_code); S(result_error_nomem); S(result_error_toobig);
    S(result_int); S(result_int64); S(result_null); S(result_pointer); S(result_subtype);
    S(result_text); S(result_text16); S(result_text16be); S(result_text16le); S(result_text64);
    S(result_value); S(result_zeroblob); S(result_zeroblob64);
    S(rollback_hook); S(rtree_geometry_callback); S(rtree_query_callback);
    S(serialize); S(set_authorizer); S(set_auxdata); S(set_clientdata); S(set_errmsg);
    S(set_last_insert_rowid); S(setlk_timeout); S(shutdown); S(sleep);
    S(soft_heap_limit); S(soft_heap_limit64); S(sourceid); S(sql);
    S(status); S(status64); S(step); S(stmt_busy); S(stmt_explain); S(stmt_isexplain);
    S(stmt_readonly); S(stmt_status);
    S(str_append); S(str_appendall); S(str_appendchar); S(str_errcode); S(str_finish);
    S(str_length); S(str_new); S(str_reset); S(str_value);
    S(strglob); S(stricmp); S(strlike); S(strnicmp); S(system_errno);
    S(table_column_metadata); S(test_control); S(thread_cleanup); S(threadsafe);
    S(total_changes); S(total_changes64); S(trace); S(trace_v2); S(transfer_bindings); S(txn_state);
    S(update_hook); S(uri_boolean); S(uri_int64); S(uri_key); S(uri_parameter); S(user_data);
    S(value_blob); S(value_bytes); S(value_bytes16); S(value_double); S(value_dup); S(value_encoding);
    S(value_free); S(value_frombind); S(value_int); S(value_int64); S(value_nochange);
    S(value_numeric_type); S(value_pointer); S(value_subtype);
    S(value_text); S(value_text16); S(value_text16be); S(value_text16le); S(value_type);
    S(vfs_find); S(vfs_register); S(vfs_unregister);
    S(vtab_collation); S(vtab_config); S(vtab_distinct); S(vtab_in); S(vtab_in_first);
    S(vtab_in_next); S(vtab_nochange); S(vtab_on_conflict); S(vtab_rhs_value);
    S(wal_autocheckpoint); S(wal_checkpoint); S(wal_checkpoint_v2); S(wal_hook);
#undef S

#ifndef __x86_64__
    /* Route all host libsqlite3 allocations into < 2 GiB guest heap before libsqlite3 initializes */
    if (g_sq.config) g_sq.config(4 /* SQLITE_CONFIG_MALLOC */, &g_sq_mem_methods);
#endif

    if (g_sq.libversion) {
        const char *ver = g_sq.libversion();
#ifdef __x86_64__
        if (ver) snprintf(g_sqlite3_version, sizeof(g_sqlite3_version), "%s", ver);
#else
        if (ver) {
            if (Sqlite3LowData *d = sqlite3_low_data())
                snprintf(d->version, sizeof(d->version), "%s", ver);
        }
#endif
    }
}

static inline HostSqlite *sq()
{
    pthread_once(&g_sq_once, init_host_sqlite_once);
    return &g_sq;
}

/* ---- Guest string/buffer probing helpers (chunked, no artificial string length cap) ---- */
static inline bool probe_cstr_len(const char *s, size_t *out_len)
{
    size_t total = 0;
    constexpr size_t CHUNK = 65536u;
    const char *p = s;
    for (;;) {
        size_t n = 0;
        if (!tt_safe_strnlen(p, 1, CHUNK, &n)) return false;
        total += n;
        if (n < CHUNK) { if (out_len) *out_len = total; return true; }
        if ((uintptr_t)p > UINTPTR_MAX - CHUNK) return false;
        p += CHUNK;
    }
}
static inline bool probe_cstr_opt(const char *s) { return !s || probe_cstr_len(s, nullptr); }

static inline bool probe_cstr_n(const char *s, int n)
{
    if (!s) return true;
    if (n < 0) return probe_cstr_opt(s);
    if (n == 0) return true;
    size_t len = 0;
    return tt_safe_strnlen(s, 1, static_cast<size_t>(n), &len);
}

static inline bool probe_wstr_opt(const void *s)
{
    if (!s) return true;
    constexpr size_t CHUNK = 65536u;
    const WCHAR *p = static_cast<const WCHAR *>(s);
    for (;;) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(p, CHUNK, &n)) return false;
        if (n < CHUNK) return true;
        if ((uintptr_t)p > UINTPTR_MAX - CHUNK * sizeof(WCHAR)) return false;
        p += CHUNK;
    }
}

static inline bool probe_wstr_n(const void *s, int n_bytes)
{
    if (!s) return true;
    if (n_bytes < 0) return probe_wstr_opt(s);
    if (n_bytes == 0) return true;
    if (n_bytes == 1) return tt_mem_readable(s, 1);
    size_t chars = 0;
    return tt_safe_wcsnlen(static_cast<const WCHAR *>(s), static_cast<size_t>(n_bytes) / sizeof(WCHAR), &chars);
}

static inline bool probe_out_ptr(void *p, size_t sz)
{
    if (!p) return true;
    return tt_mem_writable(p, sz);
}

enum : uint8_t {
    SQ_KIND_DB = 1, SQ_KIND_MUTEX = 2, SQ_KIND_VALUE = 3, SQ_KIND_ALLOC = 4, SQ_KIND_BACKUP = 5,
    SQ_KIND_STR = 6, SQ_KIND_FNAME = 7, SQ_KIND_MUTEX_STATIC = 8, SQ_KIND_MUTEX_DB = 9, SQ_KIND_TABLE = 10,
    SQ_KIND_STMT = 11, SQ_KIND_BLOB = 12
};
struct SqLiveEntry { uint8_t kind; bool closing; uint64_t gen; };
pthread_mutex_t g_sq_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const void *, SqLiveEntry> *g_sq_live;
uint64_t g_sq_gen;
void sq_reg(const void *p, uint8_t kind)
{
    if (!p) return;
    tt::SysvScopedLock lk(g_sq_live_lock);
    if (!g_sq_live) {
        g_sq_live = new (std::nothrow) std::unordered_map<const void *, SqLiveEntry>();
        if (!g_sq_live) return;
    }
    (*g_sq_live)[p] = { kind, false, ++g_sq_gen };
}
bool sq_unreg(const void *p, uint8_t kind)
{
    if (!p) return false;
    tt::SysvScopedLock lk(g_sq_live_lock);
    if (g_sq_live) {
        auto it = g_sq_live->find(p);
        if (it != g_sq_live->end() && it->second.kind == kind && !it->second.closing) {
            g_sq_live->erase(it);
            return true;
        }
    }
    return false;
}
bool sq_begin_close(const void *p, uint64_t *out_gen)
{
    if (!p) return false;
    tt::SysvScopedLock lk(g_sq_live_lock);
    if (g_sq_live) {
        auto it = g_sq_live->find(p);
        if (it != g_sq_live->end() && it->second.kind == SQ_KIND_DB && !it->second.closing) {
            it->second.closing = true;
            *out_gen = it->second.gen;
            return true;
        }
    }
    return false;
}
uint64_t sq_get_gen(const void *p, uint8_t kind)
{
    if (!p) return 0;
    tt::SysvScopedLock lk(g_sq_live_lock);
    if (g_sq_live) {
        auto it = g_sq_live->find(p);
        if (it != g_sq_live->end() && it->second.kind == kind) return it->second.gen;
    }
    return 0;
}
void sq_end_close(const void *p, uint64_t gen, const void *dm, uint64_t dm_gen, bool closed)
{
    tt::SysvScopedLock lk(g_sq_live_lock);
    if (!g_sq_live) return;
    auto it = g_sq_live->find(p);
    if (it != g_sq_live->end() && it->second.gen == gen) {
        if (closed) g_sq_live->erase(it);
        else it->second.closing = false;
    }
    if (closed && dm && dm_gen) {
        auto dit = g_sq_live->find(dm);
        if (dit != g_sq_live->end() && dit->second.kind == SQ_KIND_MUTEX_DB && dit->second.gen == dm_gen)
            g_sq_live->erase(dit);
    }
}
bool sq_valid(const void *p, uint8_t kind)
{
    if (!p) return false;
    tt::SysvScopedLock lk(g_sq_live_lock);
    if (g_sq_live) {
        auto it = g_sq_live->find(p);
        return (it != g_sq_live->end() && it->second.kind == kind);
    }
    return false;
}
bool sq_mutex_valid(const void *m)
{
    if (!m) return false;
    tt::SysvScopedLock lk(g_sq_live_lock);
    if (g_sq_live) {
        auto it = g_sq_live->find(m);
        if (it != g_sq_live->end()) {
            uint8_t k = it->second.kind;
            return (k == SQ_KIND_MUTEX || k == SQ_KIND_MUTEX_STATIC || k == SQ_KIND_MUTEX_DB);
        }
    }
    return false;
}

static inline bool probe_in_ptr(const void *p, size_t sz)
{
    if (!p || !sz) return true;
    return tt_mem_readable(p, sz);
}

/* ---- Windows-to-Linux SQLite path translation ---- */
static std::string uri_encode_path(const std::string &s)
{
    return tt_pct_encode_pred(s, [](char c) { return c == '?' || c == '#' || c == '%' || c == ' '; });
}

static std::string translate_sqlite_path_utf8(const char *in)
{
    if (!in) return {};
    if (in[0] == '\0' || strcmp(in, ":memory:") == 0) return std::string(in);

    /* Preserve "file:" URIs while translating the embedded Windows path */
    if (strncasecmp(in, "file:", 5) == 0) {
        const char *rest = in + 5;
        const char *q = strpbrk(rest, "?#");
        std::string path_part = q ? std::string(rest, static_cast<size_t>(q - rest)) : std::string(rest);
        std::string suffix = q ? std::string(q) : std::string();

        if (path_part.empty() || path_part == ":memory:") {
            return std::string("file:") + path_part + suffix;
        }

        bool had_slash_auth = (path_part.size() >= 3 && path_part[0] == '/' && path_part[1] == '/' && path_part[2] == '/') ||
                              (path_part.size() >= 12 && strncasecmp(path_part.c_str(), "//localhost/", 12) == 0);
        std::string decoded;
        bool is_file = false;
        if (tt_file_url_to_win_path_u8(in, &decoded, nullptr, &is_file) && is_file && !decoded.empty()) {
            bool is_win_drive = decoded.size() >= 2 && isalpha(static_cast<unsigned char>(decoded[0])) && decoded[1] == ':';
            if (is_win_drive || !had_slash_auth || path_part.find('\\') != std::string::npos) {
                tt::Malloc<char> unix_p(tt_win_to_unix(decoded.c_str()));
                if (unix_p.get()) {
                    return std::string("file:") + uri_encode_path(unix_p.get()) + suffix;
                }
            }
        }
        return std::string(in);
    }

    tt::Malloc<char> unix_p(tt_win_to_unix(in));
    if (unix_p.get()) return std::string(unix_p.get());
    return std::string(in);
}

/* ---- Dynamic W^X SysV->WINAPI trampoline allocator (RX code page + adjacent RW data page, 128 slots/pair) ---- */
struct SqliteTrampSlot { void *dispatch; void *ctx; };
static size_t g_tramp_live = 0;
static size_t g_auto_ext_open_inflight = 0;

static void auto_ext_open_dec(void *)
{
    __atomic_sub_fetch(&g_auto_ext_open_inflight, 1u, __ATOMIC_SEQ_CST);
}

struct AutoExtOpenGuard {
    tt::UnwindUndo undo;
    __attribute__((always_inline)) AutoExtOpenGuard()
        : undo((__atomic_add_fetch(&g_auto_ext_open_inflight, 1u, __ATOMIC_SEQ_CST), &g_auto_ext_open_inflight),
               auto_ext_open_dec, false) {}
    __attribute__((always_inline)) ~AutoExtOpenGuard()
    {
        undo.end();
        auto_ext_open_dec(nullptr);
    }
    AutoExtOpenGuard(const AutoExtOpenGuard &) = delete;
    AutoExtOpenGuard &operator=(const AutoExtOpenGuard &) = delete;
};

#ifndef __x86_64__
/* Mirror host .rodata/.so strings (>= 2 GiB on non-LAA i386) into cached < 2 GiB guest-heap copies */
static pthread_mutex_t g_sq_str_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, void *> *g_sq_cstr_cache;
static std::unordered_map<const void *, void *> *g_sq_wstr_cache;
static std::unordered_map<uint64_t, void *> *g_sq_slice_cache;

static const char *sq_guest_cstr(const char *s)
{
    if (!s || (uintptr_t)s <= tt_probe_user_max()) return s;
    tt::SysvScopedLock lk(g_sq_str_mu);
    if (!g_sq_cstr_cache) g_sq_cstr_cache = new (std::nothrow) std::unordered_map<const void *, void *>();
    if (g_sq_cstr_cache) {
        auto it = g_sq_cstr_cache->find(s);
        if (it != g_sq_cstr_cache->end()) {
            const char *cached = static_cast<const char *>(it->second);
            if (strcmp(cached, s) == 0) return cached;
        }
    }
    size_t n = strlen(s) + 1u;
    char *g = static_cast<char *>(tt_heap_alloc(n, false));
    if (!g) return nullptr;
    memcpy(g, s, n);
    if (g_sq_cstr_cache) {
        auto it = g_sq_cstr_cache->find(s);
        if (it != g_sq_cstr_cache->end()) it->second = g;
        else if (tt::try_hash_insert_probe(*g_sq_cstr_cache)) (*g_sq_cstr_cache)[s] = g;
    }
    return g;
}

static const char *sq_guest_cstr_n(const char *s, size_t len)
{
    if (!s || (uintptr_t)s <= tt_probe_user_max()) return s;
    if (len == SIZE_MAX) return nullptr;
    uint64_t key = ((uint64_t)(uintptr_t)s << 32) | static_cast<uint32_t>(len);
    tt::SysvScopedLock lk(g_sq_str_mu);
    if (!g_sq_slice_cache) g_sq_slice_cache = new (std::nothrow) std::unordered_map<uint64_t, void *>();
    if (g_sq_slice_cache) {
        auto it = g_sq_slice_cache->find(key);
        if (it != g_sq_slice_cache->end()) {
            const char *cached = static_cast<const char *>(it->second);
            if ((len == 0 || memcmp(cached, s, len) == 0) && cached[len] == '\0') return cached;
        }
    }
    char *g = static_cast<char *>(tt_heap_alloc(len + 1u, false));
    if (!g) return nullptr;
    if (len) memcpy(g, s, len);
    g[len] = '\0';
    if (g_sq_slice_cache) {
        auto it = g_sq_slice_cache->find(key);
        if (it != g_sq_slice_cache->end()) it->second = g;
        else if (tt::try_hash_insert_probe(*g_sq_slice_cache)) (*g_sq_slice_cache)[key] = g;
    }
    return g;
}

static const void *sq_guest_wstr(const void *s)
{
    if (!s || (uintptr_t)s <= tt_probe_user_max()) return s;
    const WCHAR *ws = static_cast<const WCHAR *>(s);
    size_t wlen = tt_wcslen(ws);
    size_t n = 0;
    if (__builtin_mul_overflow(wlen + 1u, sizeof(WCHAR), &n)) return nullptr;
    tt::SysvScopedLock lk(g_sq_str_mu);
    if (!g_sq_wstr_cache) g_sq_wstr_cache = new (std::nothrow) std::unordered_map<const void *, void *>();
    if (g_sq_wstr_cache) {
        auto it = g_sq_wstr_cache->find(s);
        if (it != g_sq_wstr_cache->end()) {
            const WCHAR *cached = static_cast<const WCHAR *>(it->second);
            if (tt_wcslen(cached) == wlen && memcmp(cached, s, n) == 0) return cached;
        }
    }
    void *g = tt_heap_alloc(n, false);
    if (!g) return nullptr;
    memcpy(g, s, n);
    if (g_sq_wstr_cache) {
        auto it = g_sq_wstr_cache->find(s);
        if (it != g_sq_wstr_cache->end()) it->second = g;
        else if (tt::try_hash_insert_probe(*g_sq_wstr_cache)) (*g_sq_wstr_cache)[s] = g;
    }
    return g;
}

static const void *sq_guest_blob(const void *p, int bytes)
{
    if (!p || (uintptr_t)p <= tt_probe_user_max()) return p;
    if (bytes <= 0) return sq_guest_cstr("");
    return sq_guest_cstr_n(static_cast<const char *>(p), static_cast<size_t>(bytes));
}
#else
static inline const char *sq_guest_cstr(const char *s) { return s; }
static inline const char *sq_guest_cstr_n(const char *s, size_t) { return s; }
static inline const void *sq_guest_wstr(const void *s) { return s; }
static inline const void *sq_guest_blob(const void *p, int) { return p; }
#endif

struct SqliteTrampPool {
    struct Page {
        uint8_t *base;
        uint64_t used_mask[2];    /* 128 slots per 8 KiB RX+RW pair */
        uint64_t retired_mask[2]; /* slots deferred while sqlite3_open* is in-flight */
    };
    std::vector<Page> pages;
    void drain_retired() noexcept
    {
        for (Page &pg : pages) {
            for (size_t w = 0; w < 2; ++w) {
                pg.used_mask[w] &= ~pg.retired_mask[w];
                pg.retired_mask[w] = 0;
            }
        }
    }
    void *alloc(void *dispatch, void *ctx, int nargs)
    {
        for (Page &pg : pages) {
            for (size_t w = 0; w < 2; ++w) {
                uint64_t avail = ~pg.used_mask[w];
                if (avail) {
                    size_t bit = (size_t)__builtin_ctzll(avail);
                    size_t idx = w * 64u + bit;
                    pg.used_mask[w] |= (1ull << bit);
                    auto *data = reinterpret_cast<SqliteTrampSlot *>(pg.base + 4096);
                    __atomic_store_n(&data[idx].ctx, ctx, __ATOMIC_RELEASE);
                    __atomic_store_n(&data[idx].dispatch, dispatch, __ATOMIC_RELEASE);
                    return pg.base + idx * 32u;
                }
            }
        }
        if (!tt::try_vec_grow(pages, pages.size() + 1u)) return nullptr;
        uint8_t *base = (uint8_t *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) return nullptr;
        memset(base, 0xCC, 4096);
        for (size_t i = 0; i < 128; ++i) {
            uint8_t *s = base + i * 32u;
#ifdef __x86_64__
            int32_t disp_ctx  = (int32_t)((0x1000 + i * sizeof(SqliteTrampSlot) + offsetof(SqliteTrampSlot, ctx)) - (i * 32u + 7u));
            int32_t disp_fn   = (int32_t)((0x1000 + i * sizeof(SqliteTrampSlot)) - (i * 32u + 13u));
            s[0] = 0x48; s[1] = 0x8B; s[2] = (nargs == 3) ? 0x0D : 0x35; /* mov rcx/rsi, [rip+disp] */
            memcpy(s + 3, &disp_ctx, 4);
            s[7] = 0xFF; s[8] = 0x25; /* jmp [rip+disp] */
            memcpy(s + 9, &disp_fn, 4);
#else
            uint32_t addr_fn  = (uint32_t)(uintptr_t)(base + 0x1000 + i * sizeof(SqliteTrampSlot));
            uint32_t addr_ctx = addr_fn + (uint32_t)offsetof(SqliteTrampSlot, ctx);
            if (nargs == 3) {
                s[0] = 0x83; s[1] = 0xEC; s[2] = 0x0C;             /* sub esp, 12 */
                s[3] = 0xFF; s[4] = 0x35; memcpy(s + 5, &addr_ctx, 4); /* push [addr_ctx] */
                s[9]  = 0xFF; s[10] = 0x74; s[11] = 0x24; s[12] = 0x1C; /* push [esp+28] (a2) */
                s[13] = 0xFF; s[14] = 0x74; s[15] = 0x24; s[16] = 0x1C; /* push [esp+28] (a1) */
                s[17] = 0xFF; s[18] = 0x74; s[19] = 0x24; s[20] = 0x1C; /* push [esp+28] (a0) */
                s[21] = 0xFF; s[22] = 0x15; memcpy(s + 23, &addr_fn, 4); /* call [addr_fn] */
                s[27] = 0x83; s[28] = 0xC4; s[29] = 0x1C;           /* add esp, 28 */
                s[30] = 0xC3;                                       /* ret */
            } else {
                s[0] = 0x83; s[1] = 0xEC; s[2] = 0x04;             /* sub esp, 4 */
                s[3] = 0xFF; s[4] = 0x35; memcpy(s + 5, &addr_ctx, 4); /* push [addr_ctx] */
                s[9] = 0xFF; s[10] = 0x74; s[11] = 0x24; s[12] = 0x0C; /* push [esp+12] (a0) */
                s[13] = 0xFF; s[14] = 0x15; memcpy(s + 15, &addr_fn, 4); /* call [addr_fn] */
                s[19] = 0x83; s[20] = 0xC4; s[21] = 0x0C;           /* add esp, 12 */
                s[22] = 0xC3;                                       /* ret */
            }
#endif
        }
        if (mprotect(base, 4096, PROT_READ | PROT_EXEC) != 0) { munmap(base, 8192); return nullptr; }
        tt_vm_hide_range(base, 8192);
        pages.push_back(Page{ base, { 1ull, 0ull }, { 0ull, 0ull } });
        auto *data = reinterpret_cast<SqliteTrampSlot *>(base + 4096);
        __atomic_store_n(&data[0].ctx, ctx, __ATOMIC_RELEASE);
        __atomic_store_n(&data[0].dispatch, dispatch, __ATOMIC_RELEASE);
        return base;
    }
    void release(void *tramp, bool defer = false) noexcept
    {
        uintptr_t addr = reinterpret_cast<uintptr_t>(tramp);
        for (Page &pg : pages) {
            uintptr_t base = reinterpret_cast<uintptr_t>(pg.base);
            if (addr >= base && addr < base + 4096u && ((addr - base) & 31u) == 0) {
                size_t idx = (size_t)(addr - base) / 32u;
                auto *data = reinterpret_cast<SqliteTrampSlot *>(pg.base + 4096);
                __atomic_store_n(&data[idx].ctx, nullptr, __ATOMIC_RELEASE);
                uint64_t mask = 1ull << (idx % 64u);
                if (defer) {
                    pg.retired_mask[idx / 64u] |= mask;
                } else {
                    pg.used_mask[idx / 64u] &= ~mask;
                    pg.retired_mask[idx / 64u] &= ~mask;
                }
                return;
            }
        }
    }
};

/* ---- Dynamic SysV->WINAPI destructor trampoline pool (keyed by GuestDestructor) ---- */
pthread_mutex_t g_dtor_mutex = PTHREAD_MUTEX_INITIALIZER;
SqliteTrampPool g_dtor_pool;
std::unordered_map<GuestDestructor, HostDestructor> g_dtor_map;
std::unordered_set<HostDestructor> g_dtor_tramp_set;

static void sysv_dtor_dispatch(void *p, void *ctx)
{
    auto fn = reinterpret_cast<GuestDestructor>(ctx);
    if (fn) { tt::AppCall app; fn(p); }
}

static bool is_dtor_trampoline(HostDestructor fn)
{
    tt::SysvScopedLock lk(g_dtor_mutex);
    return g_dtor_tramp_set.count(fn) != 0;
}

template <class Fn>
static inline bool cb_fn_ok(Fn fn)
{
    return !fn || tt_code_callable(reinterpret_cast<const void *>(fn));
}

static int resolve_destructor(GuestDestructor xDel, HostDestructor &out_hd)
{
    uintptr_t v = reinterpret_cast<uintptr_t>(xDel);
    if (v == SQLITE_STATIC_VAL) {
        out_hd = reinterpret_cast<HostDestructor>(SQLITE_STATIC_VAL);
        return SQLITE_OK_;
    }
    if (v == SQLITE_TRANSIENT_VAL) {
        out_hd = reinterpret_cast<HostDestructor>(SQLITE_TRANSIENT_VAL);
        return SQLITE_OK_;
    }
    if (!tt_code_callable(reinterpret_cast<const void *>(xDel))) return SQLITE_MISUSE_;
    tt::SysvScopedLock lk(g_dtor_mutex);
    auto it = g_dtor_map.find(xDel);
    if (it != g_dtor_map.end()) {
        out_hd = it->second;
        return SQLITE_OK_;
    }
    void *tramp = g_dtor_pool.alloc(reinterpret_cast<void *>(&sysv_dtor_dispatch), reinterpret_cast<void *>(xDel), 1);
    if (!tramp) return SQLITE_NOMEM_;
    size_t need = 0;
    if (!tt::hash_insert_probe_bytes(g_dtor_map, &need) || !tt::try_hash_insert_probe(g_dtor_tramp_set, need)) {
        g_dtor_pool.release(tramp);
        return SQLITE_NOMEM_;
    }
    auto hd = reinterpret_cast<HostDestructor>(tramp);
    g_dtor_map.emplace(xDel, hd);
    g_dtor_tramp_set.insert(hd);
    __atomic_add_fetch(&g_tramp_live, 1u, __ATOMIC_RELEASE);
    out_hd = hd;
    return SQLITE_OK_;
}

/* ---- Per-DB hook trampolines & R-Tree geometry ownership ---- */
struct RtreeGeomCtx {
    GuestRtreeGeomCb fn;
    void *ctx;
};

template <class T>
class SqRef {
    T *p_ = nullptr;
public:
    SqRef() = default;
    SqRef(std::nullptr_t) noexcept {}
    explicit SqRef(T *p) noexcept : p_(p) {}
    SqRef(const SqRef &o) noexcept : p_(o.p_) { if (p_) p_->refs.fetch_add(1, std::memory_order_relaxed); }
    SqRef(SqRef &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    ~SqRef() { reset(); }
    SqRef &operator=(const SqRef &o) noexcept {
        if (this != &o) {
            if (o.p_) o.p_->refs.fetch_add(1, std::memory_order_relaxed);
            reset();
            p_ = o.p_;
        }
        return *this;
    }
    SqRef &operator=(SqRef &&o) noexcept {
        if (this != &o) { reset(); p_ = o.p_; o.p_ = nullptr; }
        return *this;
    }
    SqRef &operator=(std::nullptr_t) noexcept { reset(); return *this; }
    void reset(T *p = nullptr) noexcept {
        T *old = p_;
        p_ = p;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    T *get() const noexcept { return p_; }
    T *operator->() const noexcept { return p_; }
    T &operator*() const noexcept { return *p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }
};

struct DbHooks {
    std::atomic<uint32_t> refs{1};
    bool zombie_sentinel_attached = false;

    GuestBusyCb busy_cb = nullptr;
    void *busy_arg = nullptr;

    GuestAuthCb auth_cb = nullptr;
    void *auth_arg = nullptr;

    GuestTraceCb trace_cb = nullptr;
    void *trace_arg = nullptr;

    GuestTraceV2Cb trace_v2_cb = nullptr;
    void *trace_v2_arg = nullptr;

    GuestProfileCb profile_cb = nullptr;
    void *profile_arg = nullptr;

    GuestCommitCb commit_cb = nullptr;
    void *commit_arg = nullptr;

    GuestRollbackCb rollback_cb = nullptr;
    void *rollback_arg = nullptr;

    GuestUpdateCb update_cb = nullptr;
    void *update_arg = nullptr;

    GuestProgressCb progress_cb = nullptr;
    void *progress_arg = nullptr;

    GuestWalCb wal_cb = nullptr;
    void *wal_arg = nullptr;

    GuestCollNeededCb coll_needed_cb = nullptr;
    void *coll_needed_arg = nullptr;

    GuestCollNeeded16Cb coll_needed16_cb = nullptr;
    void *coll_needed16_arg = nullptr;

    std::vector<std::unique_ptr<RtreeGeomCtx>> rtree_geoms;
};

struct alignas(64) HookShard {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_map<sqlite3 *, SqRef<DbHooks>> map;
};
constexpr size_t kHookShards = 64;
HookShard g_hook_shards[kHookShards];
std::atomic<size_t> g_hooks_count{0};

static inline HookShard &hook_shard(sqlite3 *db)
{
    uintptr_t x = (uintptr_t)db;
    return g_hook_shards[((x >> 4) ^ (x >> 11)) & (kHookShards - 1)];
}

template <class Cb>
static inline void load_db_hook(sqlite3 *db, Cb DbHooks::*cb_m, void *DbHooks::*arg_m, Cb &cb, void *&arg)
{
    if (g_hooks_count.load(std::memory_order_acquire) == 0) return;
    HookShard &sh = hook_shard(db);
    tt::SysvScopedRdLock lk(sh.lock);
    auto it = sh.map.find(db);
    if (it != sh.map.end()) {
        cb = it->second.get()->*cb_m;
        arg = it->second.get()->*arg_m;
    }
}

static void erase_db_hooks(sqlite3 *db)
{
    if (g_hooks_count.load(std::memory_order_acquire) == 0) return;
    HookShard &sh = hook_shard(db);
    SqRef<DbHooks> doomed;
    {
        tt::SysvScopedWrLock lk(sh.lock);
        auto it = sh.map.find(db);
        if (it != sh.map.end()) {
            doomed = std::move(it->second);
            sh.map.erase(it);
            g_hooks_count.fetch_sub(1, std::memory_order_release);
        }
    }
}

static void sysv_db_hooks_cleanup(void *p)
{
    erase_db_hooks(static_cast<sqlite3 *>(p));
}

static int sysv_zombie_dummy_coll(void *, int, const void *, int, const void *)
{
    return 0;
}

static SqRef<DbHooks> get_or_create_db_hooks(sqlite3 *db)
{
    HookShard &sh = hook_shard(db);
    {
        tt::SysvScopedRdLock lk(sh.lock);
        auto it = sh.map.find(db);
        if (it != sh.map.end()) return it->second;
    }
    tt::SysvScopedWrLock lk(sh.lock);
    auto it = sh.map.find(db);
    if (it != sh.map.end()) return it->second;
    SqRef<DbHooks> h(new (std::nothrow) DbHooks());
    if (!h) return nullptr;
    if (!tt::try_hash_insert_probe(sh.map)) return nullptr;
    sh.map.emplace(db, h);
    g_hooks_count.fetch_add(1, std::memory_order_release);
    return h;
}

static int sysv_busy_tramp(void *p, int count)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestBusyCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::busy_cb, &DbHooks::busy_arg, cb, arg);
    if (!cb) return 0;
    tt::AppCall app;
    return cb(arg, count);
}

static int sysv_auth_tramp(void *p, int action, const char *a, const char *b, const char *c, const char *d)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestAuthCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::auth_cb, &DbHooks::auth_arg, cb, arg);
    if (!cb) return 0;
    tt::AppCall app;
    return cb(arg, action, a, b, c, d);
}

static void sysv_trace_tramp(void *p, const char *sql)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestTraceCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::trace_cb, &DbHooks::trace_arg, cb, arg);
    if (cb) { tt::AppCall app; cb(arg, sql); }
}

static int sysv_trace_v2_tramp(unsigned mask, void *p, void *x, void *y)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestTraceV2Cb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::trace_v2_cb, &DbHooks::trace_v2_arg, cb, arg);
    if (!cb) return 0;
    tt::AppCall app;
    return cb(mask, arg, x, y);
}

static void sysv_profile_tramp(void *p, const char *sql, sqlite3_uint64 ns)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestProfileCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::profile_cb, &DbHooks::profile_arg, cb, arg);
    if (cb) { tt::AppCall app; cb(arg, sql, ns); }
}

static int sysv_commit_tramp(void *p)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestCommitCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::commit_cb, &DbHooks::commit_arg, cb, arg);
    if (!cb) return 0;
    tt::AppCall app;
    return cb(arg);
}

static void sysv_rollback_tramp(void *p)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestRollbackCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::rollback_cb, &DbHooks::rollback_arg, cb, arg);
    if (cb) { tt::AppCall app; cb(arg); }
}

static void sysv_update_tramp(void *p, int op, const char *dbname, const char *tbl, sqlite3_int64 rowid)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestUpdateCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::update_cb, &DbHooks::update_arg, cb, arg);
    if (cb) { tt::AppCall app; cb(arg, op, dbname, tbl, rowid); }
}

static int sysv_progress_tramp(void *p)
{
    sqlite3 *db = static_cast<sqlite3 *>(p);
    GuestProgressCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::progress_cb, &DbHooks::progress_arg, cb, arg);
    if (!cb) return 0;
    tt::AppCall app;
    return cb(arg);
}

static int sysv_wal_tramp(void *p, sqlite3 *db, const char *dbname, int pages)
{
    (void)p;
    GuestWalCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::wal_cb, &DbHooks::wal_arg, cb, arg);
    if (!cb) return SQLITE_OK_;
    tt::AppCall app;
    return cb(arg, db, dbname, pages);
}

static void sysv_coll_needed_tramp(void *p, sqlite3 *db, int enc, const char *name)
{
    (void)p;
    GuestCollNeededCb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::coll_needed_cb, &DbHooks::coll_needed_arg, cb, arg);
    if (cb) { tt::AppCall app; cb(arg, db, enc, name); }
}

static void sysv_coll_needed16_tramp(void *p, sqlite3 *db, int enc, const void *name)
{
    (void)p;
    GuestCollNeeded16Cb cb = nullptr;
    void *arg = nullptr;
    load_db_hook(db, &DbHooks::coll_needed16_cb, &DbHooks::coll_needed16_arg, cb, arg);
    if (cb) { tt::AppCall app; cb(arg, db, enc, name); }
}

/* ---- Autovacuum pages trampoline ---- */
struct AutovacCtx {
    GuestAutovacCb fn;
    GuestDestructor dtor;
    void *arg;
};

static unsigned int sysv_autovac_tramp(void *p, const char *zSchema, unsigned int nPages, unsigned int nFree, unsigned int szPage)
{
    auto *ctx = static_cast<AutovacCtx *>(p);
    if (!ctx || !ctx->fn) return 0;
    tt::AppCall app;
    return ctx->fn(ctx->arg, zSchema, nPages, nFree, szPage);
}

static void sysv_autovac_dtor(void *p)
{
    auto *ctx = static_cast<AutovacCtx *>(p);
    if (!ctx) return;
    GuestDestructor d = ctx->dtor;
    void *a = ctx->arg;
    delete ctx;
    if (d) { tt::AppCall app; d(a); }
}

/* ---- Custom function / window function / collation trampolines ---- */
struct FuncCtx {
    static constexpr uint32_t MAGIC = 0x53514643u; /* 'SQFC' */
    uint32_t magic = MAGIC;
    void *guest_pApp = nullptr;
    GuestFuncCb xFunc = nullptr;
    GuestFuncCb xStep = nullptr;
    GuestFinalCb xFinal = nullptr;
    GuestFinalCb xValue = nullptr;
    GuestFuncCb xInverse = nullptr;
    GuestDestructor xDestroy = nullptr;
};

pthread_mutex_t g_func_ctx_mutex = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_func_ctx_set;

static void sysv_func_xFunc(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    void *raw = sq()->user_data ? sq()->user_data(ctx) : nullptr;
    auto *fc = static_cast<FuncCtx *>(raw);
    if (fc && fc->xFunc) { tt::AppCall app; fc->xFunc(ctx, argc, argv); }
}

static void sysv_func_xStep(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    void *raw = sq()->user_data ? sq()->user_data(ctx) : nullptr;
    auto *fc = static_cast<FuncCtx *>(raw);
    if (fc && fc->xStep) { tt::AppCall app; fc->xStep(ctx, argc, argv); }
}

static void sysv_func_xFinal(sqlite3_context *ctx)
{
    void *raw = sq()->user_data ? sq()->user_data(ctx) : nullptr;
    auto *fc = static_cast<FuncCtx *>(raw);
    if (fc && fc->xFinal) { tt::AppCall app; fc->xFinal(ctx); }
}

static void sysv_func_xValue(sqlite3_context *ctx)
{
    void *raw = sq()->user_data ? sq()->user_data(ctx) : nullptr;
    auto *fc = static_cast<FuncCtx *>(raw);
    if (fc && fc->xValue) { tt::AppCall app; fc->xValue(ctx); }
}

static void sysv_func_xInverse(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    void *raw = sq()->user_data ? sq()->user_data(ctx) : nullptr;
    auto *fc = static_cast<FuncCtx *>(raw);
    if (fc && fc->xInverse) { tt::AppCall app; fc->xInverse(ctx, argc, argv); }
}

static void sysv_func_xDestroy(void *p)
{
    auto *fc = static_cast<FuncCtx *>(p);
    if (!fc) return;
    {
        tt::SysvScopedLock lk(g_func_ctx_mutex);
        g_func_ctx_set.erase(fc);
    }
    GuestDestructor d = fc->xDestroy;
    void *gapp = fc->guest_pApp;
    tt::kill_magic(fc->magic);
    delete fc;
    if (d) { tt::AppCall app; d(gapp); }
}

struct CollCtx {
    GuestCollCmpCb cmp = nullptr;
    GuestDestructor dtor = nullptr;
    void *arg = nullptr;
};

static int sysv_coll_cmp(void *p, int lenA, const void *a, int lenB, const void *b)
{
    auto *cc = static_cast<CollCtx *>(p);
    if (!cc || !cc->cmp) return 0;
    tt::AppCall app;
    return cc->cmp(cc->arg, lenA, a, lenB, b);
}

static void sysv_coll_dtor(void *p)
{
    auto *cc = static_cast<CollCtx *>(p);
    if (!cc) return;
    GuestDestructor d = cc->dtor;
    void *a = cc->arg;
    delete cc;
    if (d) { tt::AppCall app; d(a); }
}

/* ---- R-Tree callback trampolines ---- */
/* Common 5-field header of both sqlite3_rtree_geometry and sqlite3_rtree_query_info */
struct RtreeCommonHdr {
    void *pContext;
    int nParam;
    sqlite3_rtree_dbl *aParam;
    void *pUser;
    HostDestructor xDelUser;
};

static void wrap_rtree_del_user(RtreeCommonHdr *hdr)
{
    if (!hdr || !hdr->xDelUser) return;
    if (is_dtor_trampoline(hdr->xDelUser)) return;
    HostDestructor hd = nullptr;
    if (resolve_destructor(reinterpret_cast<GuestDestructor>(hdr->xDelUser), hd) == SQLITE_OK_) {
        hdr->xDelUser = hd;
    } else {
        hdr->xDelUser = nullptr;
    }
}

struct RtreeCtxRestore {
    RtreeCommonHdr *hdr;
    void *saved;
};

static void rtree_restore_unwind(void *p)
{
    auto *st = static_cast<RtreeCtxRestore *>(p);
    if (!st) return;
    if (st->hdr) {
        wrap_rtree_del_user(st->hdr);
        st->hdr->pContext = st->saved;
    }
    delete st;
}

static int sysv_rtree_geom_tramp(sqlite3_rtree_geometry *g, int nCoord, sqlite3_rtree_dbl *aCoord, int *pRes)
{
    if (!g) return SQLITE_ERROR_;
    auto *hdr = reinterpret_cast<RtreeCommonHdr *>(g);
    auto *rc = static_cast<RtreeGeomCtx *>(hdr->pContext);
    if (!rc || !rc->fn) return SQLITE_ERROR_;
    void *saved = hdr->pContext;
    auto *undo_st = new (std::nothrow) RtreeCtxRestore{ hdr, saved };
    if (!undo_st) return SQLITE_NOMEM_;
    tt::UnwindUndo restore(undo_st, rtree_restore_unwind);
    hdr->pContext = rc->ctx;
    int r;
    { tt::AppCall app; r = rc->fn(g, nCoord, aCoord, pRes); }
    restore.end();
    wrap_rtree_del_user(hdr);
    hdr->pContext = saved;
    delete undo_st;
    return r;
}

struct RtreeQueryFlag {
    std::atomic<uint32_t> refs{1};
    bool ran = false;
};

struct RtreeQueryCtx {
    GuestRtreeQueryCb fn;
    GuestDestructor dtor;
    void *ctx;
    SqRef<RtreeQueryFlag> dtor_ran;
};

static int sysv_rtree_query_tramp(sqlite3_rtree_query_info *info)
{
    if (!info) return SQLITE_ERROR_;
    auto *hdr = reinterpret_cast<RtreeCommonHdr *>(info);
    auto *rc = static_cast<RtreeQueryCtx *>(hdr->pContext);
    if (!rc || !rc->fn) return SQLITE_ERROR_;
    void *saved = hdr->pContext;
    auto *undo_st = new (std::nothrow) RtreeCtxRestore{ hdr, saved };
    if (!undo_st) return SQLITE_NOMEM_;
    tt::UnwindUndo restore(undo_st, rtree_restore_unwind);
    hdr->pContext = rc->ctx;
    int r;
    { tt::AppCall app; r = rc->fn(info); }
    restore.end();
    wrap_rtree_del_user(hdr);
    hdr->pContext = saved;
    delete undo_st;
    return r;
}

static void sysv_rtree_query_dtor(void *p)
{
    auto *rc = static_cast<RtreeQueryCtx *>(p);
    if (!rc) return;
    if (rc->dtor_ran) rc->dtor_ran->ran = true;
    GuestDestructor d = rc->dtor;
    void *c = rc->ctx;
    delete rc;
    if (d) { tt::AppCall app; d(c); }
}

/* ---- Virtual table module wrapper ---- */
using GuestShadowNameCb = int (WINAPI *)(const char *);
using HostShadowNameCb = int (*)(const char *);
pthread_mutex_t g_shadow_mutex = PTHREAD_MUTEX_INITIALIZER;
SqliteTrampPool g_shadow_pool;
std::unordered_map<GuestShadowNameCb, HostShadowNameCb> g_shadow_map;

static int sysv_shadow_dispatch(const char *zName, void *ctx)
{
    auto fn = reinterpret_cast<GuestShadowNameCb>(ctx);
    if (!fn) return 0;
    tt::AppCall app;
    return fn(zName);
}

static HostShadowNameCb alloc_shadow_tramp(GuestShadowNameCb fn)
{
    if (!fn) return nullptr;
    tt::SysvScopedLock lk(g_shadow_mutex);
    auto it = g_shadow_map.find(fn);
    if (it != g_shadow_map.end()) return it->second;
    void *tramp = g_shadow_pool.alloc(reinterpret_cast<void *>(&sysv_shadow_dispatch), reinterpret_cast<void *>(fn), 1);
    if (!tramp) return nullptr;
    if (!tt::try_hash_insert_probe(g_shadow_map)) {
        g_shadow_pool.release(tramp);
        return nullptr;
    }
    auto hs = reinterpret_cast<HostShadowNameCb>(tramp);
    g_shadow_map.emplace(fn, hs);
    __atomic_add_fetch(&g_tramp_live, 1u, __ATOMIC_RELEASE);
    return hs;
}

struct ModWrap {
    HostSqlite3Module host_mod{};
    GuestSqlite3Module guest_mod{};
    void *guest_client = nullptr;
    GuestDestructor guest_dtor = nullptr;
    std::vector<FuncCtx *> find_func_ctxs;
};

pthread_mutex_t g_vtab_mutex = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<sqlite3_vtab *, ModWrap *> g_vtab_map;
std::unordered_map<sqlite3_vtab_cursor *, ModWrap *> g_vtab_cursor_map;

static int sysv_vtab_create(sqlite3 *db, void *pAux, int argc, const char *const *argv, sqlite3_vtab **ppVTab, char **pzErr)
{
    auto *mw = static_cast<ModWrap *>(pAux);
    if (!mw || !mw->guest_mod.xCreate) return SQLITE_ERROR_;
    int r;
    { tt::AppCall app; r = mw->guest_mod.xCreate(db, mw->guest_client, argc, argv, ppVTab, pzErr); }
    if (r == SQLITE_OK_ && ppVTab && *ppVTab) {
        bool ok = false;
        {
            tt::SysvScopedLock lk(g_vtab_mutex);
            auto it = g_vtab_map.find(*ppVTab);
            if (it != g_vtab_map.end()) { it->second = mw; ok = true; }
            else if (tt::try_hash_insert_probe(g_vtab_map)) { g_vtab_map.emplace(*ppVTab, mw); ok = true; }
        }
        if (!ok) {
            if (mw->guest_mod.xDestroy) { tt::AppCall app; mw->guest_mod.xDestroy(*ppVTab); }
            *ppVTab = nullptr;
            return SQLITE_NOMEM_;
        }
    }
    return r;
}

static int sysv_vtab_connect(sqlite3 *db, void *pAux, int argc, const char *const *argv, sqlite3_vtab **ppVTab, char **pzErr)
{
    auto *mw = static_cast<ModWrap *>(pAux);
    if (!mw || !mw->guest_mod.xConnect) return SQLITE_ERROR_;
    int r;
    { tt::AppCall app; r = mw->guest_mod.xConnect(db, mw->guest_client, argc, argv, ppVTab, pzErr); }
    if (r == SQLITE_OK_ && ppVTab && *ppVTab) {
        bool ok = false;
        {
            tt::SysvScopedLock lk(g_vtab_mutex);
            auto it = g_vtab_map.find(*ppVTab);
            if (it != g_vtab_map.end()) { it->second = mw; ok = true; }
            else if (tt::try_hash_insert_probe(g_vtab_map)) { g_vtab_map.emplace(*ppVTab, mw); ok = true; }
        }
        if (!ok) {
            if (mw->guest_mod.xDisconnect) { tt::AppCall app; mw->guest_mod.xDisconnect(*ppVTab); }
            *ppVTab = nullptr;
            return SQLITE_NOMEM_;
        }
    }
    return r;
}

static ModWrap *lookup_vtab_wrap(sqlite3_vtab *vt)
{
    tt::SysvScopedLock lk(g_vtab_mutex);
    auto it = g_vtab_map.find(vt);
    return it != g_vtab_map.end() ? it->second : nullptr;
}

static ModWrap *lookup_cursor_wrap(sqlite3_vtab_cursor *cur)
{
    tt::SysvScopedLock lk(g_vtab_mutex);
    auto it = g_vtab_cursor_map.find(cur);
    return it != g_vtab_cursor_map.end() ? it->second : nullptr;
}

static int sysv_vtab_best_index(sqlite3_vtab *vt, sqlite3_index_info *info)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xBestIndex) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xBestIndex(vt, info);
}

static int sysv_vtab_disconnect(sqlite3_vtab *vt)
{
    ModWrap *mw = nullptr;
    {
        tt::SysvScopedLock lk(g_vtab_mutex);
        auto it = g_vtab_map.find(vt);
        if (it != g_vtab_map.end()) { mw = it->second; g_vtab_map.erase(it); }
    }
    if (!mw || !mw->guest_mod.xDisconnect) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xDisconnect(vt);
}

static int sysv_vtab_destroy(sqlite3_vtab *vt)
{
    ModWrap *mw = nullptr;
    {
        tt::SysvScopedLock lk(g_vtab_mutex);
        auto it = g_vtab_map.find(vt);
        if (it != g_vtab_map.end()) { mw = it->second; g_vtab_map.erase(it); }
    }
    if (!mw || !mw->guest_mod.xDestroy) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xDestroy(vt);
}

static int sysv_vtab_open(sqlite3_vtab *vt, sqlite3_vtab_cursor **ppCur)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xOpen) return SQLITE_ERROR_;
    int r;
    { tt::AppCall app; r = mw->guest_mod.xOpen(vt, ppCur); }
    if (r == SQLITE_OK_ && ppCur && *ppCur) {
        bool ok = false;
        {
            tt::SysvScopedLock lk(g_vtab_mutex);
            auto it = g_vtab_cursor_map.find(*ppCur);
            if (it != g_vtab_cursor_map.end()) { it->second = mw; ok = true; }
            else if (tt::try_hash_insert_probe(g_vtab_cursor_map)) { g_vtab_cursor_map.emplace(*ppCur, mw); ok = true; }
        }
        if (!ok) {
            if (mw->guest_mod.xClose) { tt::AppCall app; mw->guest_mod.xClose(*ppCur); }
            *ppCur = nullptr;
            return SQLITE_NOMEM_;
        }
    }
    return r;
}

static int sysv_vtab_close(sqlite3_vtab_cursor *cur)
{
    ModWrap *mw = nullptr;
    {
        tt::SysvScopedLock lk(g_vtab_mutex);
        auto it = g_vtab_cursor_map.find(cur);
        if (it != g_vtab_cursor_map.end()) { mw = it->second; g_vtab_cursor_map.erase(it); }
    }
    if (!mw || !mw->guest_mod.xClose) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xClose(cur);
}

static int sysv_vtab_filter(sqlite3_vtab_cursor *cur, int idxNum, const char *idxStr, int argc, sqlite3_value **argv)
{
    ModWrap *mw = lookup_cursor_wrap(cur);
    if (!mw || !mw->guest_mod.xFilter) return SQLITE_ERROR_;
    tt::AppCall app;
    return mw->guest_mod.xFilter(cur, idxNum, idxStr, argc, argv);
}

static int sysv_vtab_next(sqlite3_vtab_cursor *cur)
{
    ModWrap *mw = lookup_cursor_wrap(cur);
    if (!mw || !mw->guest_mod.xNext) return SQLITE_ERROR_;
    tt::AppCall app;
    return mw->guest_mod.xNext(cur);
}

static int sysv_vtab_eof(sqlite3_vtab_cursor *cur)
{
    ModWrap *mw = lookup_cursor_wrap(cur);
    if (!mw || !mw->guest_mod.xEof) return 1;
    tt::AppCall app;
    return mw->guest_mod.xEof(cur);
}

static int sysv_vtab_column(sqlite3_vtab_cursor *cur, sqlite3_context *ctx, int col)
{
    ModWrap *mw = lookup_cursor_wrap(cur);
    if (!mw || !mw->guest_mod.xColumn) return SQLITE_ERROR_;
    tt::AppCall app;
    return mw->guest_mod.xColumn(cur, ctx, col);
}

static int sysv_vtab_rowid(sqlite3_vtab_cursor *cur, sqlite3_int64 *pRowid)
{
    ModWrap *mw = lookup_cursor_wrap(cur);
    if (!mw || !mw->guest_mod.xRowid) return SQLITE_ERROR_;
    tt::AppCall app;
    return mw->guest_mod.xRowid(cur, pRowid);
}

static int sysv_vtab_update(sqlite3_vtab *vt, int argc, sqlite3_value **argv, sqlite3_int64 *pRowid)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xUpdate) return SQLITE_ERROR_;
    tt::AppCall app;
    return mw->guest_mod.xUpdate(vt, argc, argv, pRowid);
}

static int sysv_vtab_begin(sqlite3_vtab *vt)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xBegin) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xBegin(vt);
}

static int sysv_vtab_sync(sqlite3_vtab *vt)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xSync) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xSync(vt);
}

static int sysv_vtab_commit(sqlite3_vtab *vt)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xCommit) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xCommit(vt);
}

static int sysv_vtab_rollback(sqlite3_vtab *vt)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xRollback) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xRollback(vt);
}

static int sysv_vtab_rename(sqlite3_vtab *vt, const char *zNew)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xRename) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xRename(vt, zNew);
}

static int sysv_vtab_savepoint(sqlite3_vtab *vt, int n)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xSavepoint) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xSavepoint(vt, n);
}

static int sysv_vtab_release(sqlite3_vtab *vt, int n)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xRelease) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xRelease(vt, n);
}

static int sysv_vtab_rollback_to(sqlite3_vtab *vt, int n)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xRollbackTo) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xRollbackTo(vt, n);
}

static int sysv_vtab_find_function(
    sqlite3_vtab *vt, int nArg, const char *zName,
    void (**pxFunc)(sqlite3_context *, int, sqlite3_value **), void **ppArg)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xFindFunction) return 0;
    GuestFuncCb gfn = nullptr;
    void *garg = nullptr;
    int r;
    { tt::AppCall app; r = mw->guest_mod.xFindFunction(vt, nArg, zName, &gfn, &garg); }
    if (r && gfn && cb_fn_ok(gfn)) {
        auto *fc = new (std::nothrow) FuncCtx();
        if (!fc) return 0;
        fc->guest_pApp = garg;
        fc->xFunc = gfn;
        bool inserted = false;
        {
            tt::SysvScopedLock lk(g_func_ctx_mutex);
            if (tt::try_hash_insert_probe(g_func_ctx_set)) {
                g_func_ctx_set.insert(fc);
                inserted = true;
            }
        }
        if (!inserted) { delete fc; return 0; }
        bool pushed = false;
        {
            tt::SysvScopedLock lk(g_vtab_mutex);
            if (tt::try_vec_grow(mw->find_func_ctxs, mw->find_func_ctxs.size() + 1u)) {
                mw->find_func_ctxs.push_back(fc);
                pushed = true;
            }
        }
        if (!pushed) {
            {
                tt::SysvScopedLock lk(g_func_ctx_mutex);
                g_func_ctx_set.erase(fc);
            }
            delete fc;
            return 0;
        }
        if (pxFunc) *pxFunc = sysv_func_xFunc;
        if (ppArg) *ppArg = fc;
    } else {
        if (pxFunc) *pxFunc = nullptr;
        if (ppArg) *ppArg = nullptr;
    }
    return r;
}

static int sysv_vtab_integrity(sqlite3_vtab *vt, const char *zSchema, const char *zTabName, int mFlags, char **pzErr)
{
    ModWrap *mw = lookup_vtab_wrap(vt);
    if (!mw || !mw->guest_mod.xIntegrity) return SQLITE_OK_;
    tt::AppCall app;
    return mw->guest_mod.xIntegrity(vt, zSchema, zTabName, mFlags, pzErr);
}

static void sysv_vtab_mod_dtor(void *p)
{
    auto *mw = static_cast<ModWrap *>(p);
    if (!mw) return;
    {
        std::vector<FuncCtx *> fcs;
        {
            tt::SysvScopedLock lk(g_vtab_mutex);
            for (auto it = g_vtab_map.begin(); it != g_vtab_map.end(); ) {
                if (it->second == mw) it = g_vtab_map.erase(it);
                else ++it;
            }
            for (auto it = g_vtab_cursor_map.begin(); it != g_vtab_cursor_map.end(); ) {
                if (it->second == mw) it = g_vtab_cursor_map.erase(it);
                else ++it;
            }
            fcs.swap(mw->find_func_ctxs);
        }
        if (!fcs.empty()) {
            tt::SysvScopedLock lk(g_func_ctx_mutex);
            for (FuncCtx *fc : fcs) {
                g_func_ctx_set.erase(fc);
                tt::kill_magic(fc->magic);
                delete fc;
            }
        }
    }
    GuestDestructor d = mw->guest_dtor;
    void *c = mw->guest_client;
    delete mw;
    if (d) { tt::AppCall app; d(c); }
}

/* ---- Known host VFS registry ---- */
pthread_mutex_t g_vfs_mutex = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<sqlite3_vfs *> g_host_vfs_set;

/* ---- Global auto_extension / memory_alarm / config_log trampolines ---- */
using HostAutoExtEntry = void (*)(void);
pthread_mutex_t g_global_cb_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_auto_ext_op_mutex = PTHREAD_MUTEX_INITIALIZER;
SqliteTrampPool g_auto_ext_pool;
std::unordered_map<GuestAutoExtCb, HostAutoExtEntry> g_auto_ext_map;

static int sysv_auto_ext_dispatch(sqlite3 *db, char **pzErr, const sqlite3_api_routines *pApi, void *ctx)
{
    auto fn = reinterpret_cast<GuestAutoExtCb>(ctx);
    if (!fn) return SQLITE_OK_;
    tt::AppCall app;
    return fn(db, pzErr, pApi);
}

GuestMemAlarmCb g_mem_alarm_cb = nullptr;
void *g_mem_alarm_arg = nullptr;

static void sysv_mem_alarm_tramp(void *p, sqlite3_int64 used, int type)
{
    (void)p;
    GuestMemAlarmCb cb = nullptr;
    void *arg = nullptr;
    {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        cb = g_mem_alarm_cb;
        arg = g_mem_alarm_arg;
    }
    if (cb) { tt::AppCall app; cb(arg, used, type); }
}

GuestLogCb g_log_cb = nullptr;
void *g_log_arg = nullptr;

static void sysv_log_tramp(void *p, int err, const char *msg)
{
    (void)p;
    GuestLogCb cb = nullptr;
    void *arg = nullptr;
    {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        cb = g_log_cb;
        arg = g_log_arg;
    }
    if (cb) { tt::AppCall app; cb(arg, err, msg); }
}

/* ---- Stack-scoped sqlite3_exec trampoline ---- */
struct ExecCtx {
    GuestExecCb cb;
    void *arg;
};

static int sysv_exec_tramp(void *p, int cols, char **vals, char **names)
{
    auto *ec = static_cast<ExecCtx *>(p);
    if (!ec || !ec->cb) return 0;
#ifndef __x86_64__
    bool need_stage = (vals && (uintptr_t)vals > tt_probe_user_max()) ||
                      (names && (uintptr_t)names > tt_probe_user_max());
    if (!need_stage && cols > 0) {
        for (int i = 0; i < cols; ++i) {
            if ((vals && vals[i] && (uintptr_t)vals[i] > tt_probe_user_max()) ||
                (names && names[i] && (uintptr_t)names[i] > tt_probe_user_max())) {
                need_stage = true;
                break;
            }
        }
    }
    if (need_stage) {
        if (cols <= 0) {
            tt::AppCall app;
            return ec->cb(ec->arg, cols, nullptr, nullptr);
        }
        size_t n = static_cast<size_t>(cols);
        size_t arr_bytes = 0, total = 0;
        if (__builtin_mul_overflow(n, sizeof(char *), &arr_bytes)) return 1;
        if (vals && __builtin_add_overflow(total, arr_bytes, &total)) return 1;
        if (names && __builtin_add_overflow(total, arr_bytes, &total)) return 1;
        for (size_t i = 0; i < n; ++i) {
            if (vals && vals[i] && (uintptr_t)vals[i] > tt_probe_user_max()) {
                size_t slen = strlen(vals[i]) + 1u;
                if (__builtin_add_overflow(total, slen, &total)) return 1;
            }
            if (names && names[i] && (uintptr_t)names[i] > tt_probe_user_max()) {
                size_t slen = strlen(names[i]) + 1u;
                if (__builtin_add_overflow(total, slen, &total)) return 1;
            }
        }
        uint8_t *stage = static_cast<uint8_t *>(tt_heap_alloc(total, false));
        if (!stage) return 1;
        size_t off = 0;
        char **gv = nullptr, **gn = nullptr;
        if (vals) { gv = reinterpret_cast<char **>(stage + off); off += arr_bytes; }
        if (names) { gn = reinterpret_cast<char **>(stage + off); off += arr_bytes; }
        for (size_t i = 0; i < n; ++i) {
            if (gv) {
                if (vals[i] && (uintptr_t)vals[i] > tt_probe_user_max()) {
                    size_t slen = strlen(vals[i]) + 1u;
                    char *dst = reinterpret_cast<char *>(stage + off);
                    memcpy(dst, vals[i], slen);
                    off += slen;
                    gv[i] = dst;
                } else {
                    gv[i] = vals[i];
                }
            }
            if (gn) {
                if (names[i] && (uintptr_t)names[i] > tt_probe_user_max()) {
                    size_t slen = strlen(names[i]) + 1u;
                    char *dst = reinterpret_cast<char *>(stage + off);
                    memcpy(dst, names[i], slen);
                    off += slen;
                    gn[i] = dst;
                } else {
                    gn[i] = names[i];
                }
            }
        }
        tt::UnwindUndo u(stage, [](void *x) { tt_heap_free(x); }, false);
        int r;
        { tt::AppCall app; r = ec->cb(ec->arg, cols, gv, gn); }
        u.end();
        tt_heap_free(stage);
        return r;
    }
#endif
    tt::AppCall app;
    return ec->cb(ec->arg, cols, vals, names);
}

/* ---- Safe guest-va_list SQLite printf formatter ----
 * Reads arguments directly from Windows va_list (8-byte slots on x64 ms_abi,
 * 4-byte stack slots on i386 cdecl) without ever crossing va_list ABIs. */
struct WinVaReader {
    const uint8_t *cur;
    explicit WinVaReader(void *ap) : cur(static_cast<const uint8_t *>(ap)) {}

    template <typename T>
    T next_slot()
    {
        if (!cur) return T{};
        T v{};
#ifdef __x86_64__
        /* Win64 va_list: every scalar/pointer/double occupies an 8-byte slot */
        uint64_t raw = 0;
        if (tt_mem_readable(cur, 8)) memcpy(&raw, cur, 8);
        cur += 8;
        if constexpr (sizeof(T) == 8) {
            memcpy(&v, &raw, 8);
        } else {
            memcpy(&v, &raw, sizeof(T));
        }
#else
        /* Win32 cdecl va_list: 4-byte aligned slots, 8 bytes for int64/double */
        size_t sz = sizeof(T) < 4 ? 4 : sizeof(T);
        if (tt_mem_readable(cur, sz)) memcpy(&v, cur, sizeof(T));
        cur += sz;
#endif
        return v;
    }
};

static bool append_quoted_sql(tt::TryBuf &out, const char *s, size_t len, char quote_ch, bool wrap)
{
    if (!s) {
        const char *lit = wrap ? "NULL" : "(NULL)";
        return out.append(lit, strlen(lit));
    }
    if (wrap && !out.append(&quote_ch, 1)) return false;
    size_t i = 0;
    while (i < len) {
        size_t j = i;
        while (j < len && s[j] != quote_ch) ++j;
        if (j > i && !out.append(s + i, j - i)) return false;
        if (j < len) {
            const char qq[2] = { quote_ch, quote_ch };
            if (!out.append(qq, 2)) return false;
            i = j + 1;
        } else {
            break;
        }
    }
    if (wrap && !out.append(&quote_ch, 1)) return false;
    return true;
}

static inline bool probe_fmt_str(const char *s, int64_t prec, size_t &out_len)
{
    out_len = 0;
    if (!s) return false;
    if (prec == 0) return true;
    if (prec > 0) return tt_safe_strnlen(s, 1, static_cast<size_t>(prec), &out_len);
    return probe_cstr_len(s, &out_len);
}

static bool format_sqlite_va(const char *fmt, void *va_ptr, tt::TryBuf &out)
{
    out = tt::TryBuf();
    if (!fmt || !probe_cstr_opt(fmt)) return true;
    WinVaReader va(va_ptr);
    bool oom = false;

    auto append_data = [&](const char *data, size_t n) {
        if (oom || n == 0) return;
        if (!out.append(data, n)) oom = true;
    };
    auto append_chars = [&](size_t n, char ch) {
        if (oom || n == 0) return;
        char blk[1024];
        size_t fill = n < sizeof(blk) ? n : sizeof(blk);
        memset(blk, ch, fill);
        while (n > 0 && !oom) {
            size_t step = n < sizeof(blk) ? n : sizeof(blk);
            if (!out.append(blk, step)) { oom = true; return; }
            n -= step;
        }
    };

    for (const char *p = fmt; *p && !oom; ) {
        if (*p != '%') {
            const char *start = p;
            while (*p && *p != '%') ++p;
            append_data(start, static_cast<size_t>(p - start));
            continue;
        }
        ++p; /* skip '%' */
        if (*p == '%') { append_chars(1, '%'); ++p; continue; }
        if (!*p) break;

        /* Flags */
        bool flag_minus = false, flag_plus = false, flag_space = false, flag_hash = false, flag_zero = false, flag_alt = false;
        while (*p) {
            if (*p == '-') flag_minus = true;
            else if (*p == '+') flag_plus = true;
            else if (*p == ' ') flag_space = true;
            else if (*p == '#') flag_hash = true;
            else if (*p == '0') flag_zero = true;
            else if (*p == '!') flag_alt = true;
            else break;
            ++p;
        }
        (void)flag_alt;

        /* Width (64-bit accumulation, INT_MAX clamp for snprintf int width) */
        int64_t width = 0;
        bool has_width = false;
        if (*p == '*') {
            int64_t w = static_cast<int64_t>(va.next_slot<int32_t>());
            if (w < 0) { flag_minus = true; w = (w >= -INT_MAX) ? -w : 0; }
            width = w;
            has_width = true;
            ++p;
        } else {
            while (*p >= '0' && *p <= '9') {
                has_width = true;
                if (width < INT_MAX) {
                    width = width * 10 + (*p - '0');
                    if (width > INT_MAX) width = INT_MAX;
                }
                ++p;
            }
        }

        /* Precision (64-bit accumulation, INT_MAX clamp for snprintf int prec) */
        int64_t prec = -1;
        if (*p == '.') {
            ++p;
            prec = 0;
            if (*p == '*') {
                int64_t pr = static_cast<int64_t>(va.next_slot<int32_t>());
                prec = pr < 0 ? -1 : std::min<int64_t>(pr, INT_MAX);
                ++p;
            } else {
                while (*p >= '0' && *p <= '9') {
                    if (prec < INT_MAX) {
                        prec = prec * 10 + (*p - '0');
                        if (prec > INT_MAX) prec = INT_MAX;
                    }
                    ++p;
                }
            }
        }

        /* Length modifier (note: '%z' is a SQLite conversion specifier, NOT a length modifier!) */
        int len_mod = 0; /* 0=default, 1=l, 2=ll, -1=h */
        if (p[0] == 'l' && p[1] == 'l') { len_mod = 2; p += 2; }
        else if (p[0] == 'l') { len_mod = 1; ++p; }
        else if (p[0] == 'h' && p[1] == 'h') { len_mod = -1; p += 2; }
        else if (p[0] == 'h') { len_mod = -1; ++p; }
        else if (p[0] == 'I' && p[1] == '6' && p[2] == '4') { len_mod = 2; p += 3; }

        char spec = *p ? *p++ : '\0';
        if (!spec) break;

        /* Build a clean standard format spec for numeric types */
        auto build_num_fmt = [&](const char *len_str, char conv) {
            std::string f = "%";
            if (flag_minus) f += '-';
            if (flag_plus) f += '+';
            if (flag_space) f += ' ';
            if (flag_hash) f += '#';
            if (flag_zero && !flag_minus) f += '0';
            if (has_width) f += std::to_string(width);
            if (prec >= 0) { f += '.'; f += std::to_string(prec); }
            f += len_str;
            f += conv;
            return f;
        };

        auto emit_printf = [&](const std::string &f, auto val) {
            char tmp[512];
            int n = snprintf(tmp, sizeof(tmp), f.c_str(), val);
            if (n <= 0) return;
            if (static_cast<size_t>(n) < sizeof(tmp)) {
                append_data(tmp, static_cast<size_t>(n));
                return;
            }
            size_t need = static_cast<size_t>(n);
            tt::Malloc<char> dyn(static_cast<char *>(malloc(need + 1)));
            if (!dyn.get()) { oom = true; return; }
            int n2 = snprintf(dyn.get(), need + 1, f.c_str(), val);
            if (n2 > 0) append_data(dyn.get(), std::min<size_t>(static_cast<size_t>(n2), need));
        };

        switch (spec) {
        case 'd':
        case 'i': {
            int64_t val = (len_mod == 2) ? va.next_slot<int64_t>() : static_cast<int64_t>(va.next_slot<int32_t>());
            emit_printf(build_num_fmt("ll", 'd'), static_cast<long long>(val));
            break;
        }
        case 'u':
        case 'o':
        case 'x':
        case 'X': {
            uint64_t val = (len_mod == 2) ? va.next_slot<uint64_t>() : static_cast<uint64_t>(va.next_slot<uint32_t>());
            emit_printf(build_num_fmt("ll", spec), static_cast<unsigned long long>(val));
            break;
        }
        case 'p': {
            uintptr_t val = reinterpret_cast<uintptr_t>(va.next_slot<void *>());
            emit_printf(build_num_fmt("ll", 'X'), static_cast<unsigned long long>(val));
            break;
        }
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G': {
            double val = va.next_slot<double>();
            emit_printf(build_num_fmt("", spec), val);
            break;
        }
        case 'c': {
            int ch = va.next_slot<int>();
            size_t repeat = prec > 0 ? static_cast<size_t>(prec) : 1u;
            size_t pad = (has_width && static_cast<size_t>(width) > repeat) ? (static_cast<size_t>(width) - repeat) : 0u;
            if (!flag_minus && pad > 0) append_chars(pad, ' ');
            append_chars(repeat, static_cast<char>(ch & 0xFF));
            if (flag_minus && pad > 0) append_chars(pad, ' ');
            break;
        }
        case 's':
        case 'z': {
            char *s = va.next_slot<char *>();
            size_t slen = 0;
            bool valid_s = probe_fmt_str(s, prec, slen);
            const char *src = valid_s ? s : "";
            size_t pad = (has_width && static_cast<size_t>(width) > slen) ? (static_cast<size_t>(width) - slen) : 0u;
            if (!flag_minus && pad > 0) append_chars(pad, ' ');
            append_data(src, slen);
            if (flag_minus && pad > 0) append_chars(pad, ' ');
            if (spec == 'z' && valid_s && sq_unreg(s, SQ_KIND_ALLOC)) {
                if (sq()->free_fn) sq()->free_fn(s);
                else free(s);
            }
            break;
        }
        case 'q':
        case 'Q':
        case 'w': {
            const char *s = va.next_slot<const char *>();
            size_t slen = 0;
            if (s && !probe_fmt_str(s, prec, slen)) s = nullptr;
            char qch = (spec == 'w') ? '"' : '\'';
            bool wrap = (spec == 'Q');
            tt::TryBuf piece;
            if (!append_quoted_sql(piece, s, slen, qch, wrap)) { oom = true; break; }
            size_t pad = (has_width && static_cast<size_t>(width) > piece.size()) ? (static_cast<size_t>(width) - piece.size()) : 0u;
            if (!flag_minus && pad > 0) append_chars(pad, ' ');
            append_data(piece.data(), piece.size());
            if (flag_minus && pad > 0) append_chars(pad, ' ');
            break;
        }
        case 'n': {
            int *dst = va.next_slot<int *>();
            if (dst && probe_out_ptr(dst, sizeof(int))) {
                *dst = static_cast<int>(out.size());
            }
            break;
        }
        default:
            append_chars(1, '%');
            append_chars(1, spec);
            break;
        }
    }
    return !oom;
}

static char *alloc_sqlite_str(const tt::TryBuf &s)
{
    auto *h = sq();
    if (!h->malloc64) return nullptr;
    char *p = static_cast<char *>(h->malloc64(static_cast<sqlite3_uint64>(s.size() + 1)));
    if (!p) return nullptr;
    if (s.size()) memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    sq_reg(p, SQ_KIND_ALLOC);
    return p;
}

} /* anonymous namespace */

/* ==========================================================================
 * 290 Exported Functions (+ 4 Exported Data Variables = 294 REAL-Wine)
 * ========================================================================== */

static WINAPI int tt_sqlite3_aggregate_count(sqlite3_context *ctx)
{
    auto *h = sq();
    return (h->aggregate_count && ctx) ? h->aggregate_count(ctx) : 0;
}

static WINAPI int tt_sqlite3_auto_extension(void (WINAPI *xEntryPoint)(void))
{
    auto *h = sq();
    if (!h->auto_extension) return SQLITE_ERROR_;
    if (!xEntryPoint || !cb_fn_ok(xEntryPoint)) return SQLITE_MISUSE_;
    auto fn = reinterpret_cast<GuestAutoExtCb>(xEntryPoint);
    tt::SysvScopedLock op_lk(g_auto_ext_op_mutex);
    HostAutoExtEntry tramp = nullptr;
    {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        if (__atomic_load_n(&g_auto_ext_open_inflight, __ATOMIC_SEQ_CST) == 0)
            g_auto_ext_pool.drain_retired();
        if (g_auto_ext_map.find(fn) != g_auto_ext_map.end()) return SQLITE_OK_;
        void *raw = g_auto_ext_pool.alloc(reinterpret_cast<void *>(&sysv_auto_ext_dispatch), reinterpret_cast<void *>(fn), 3);
        if (!raw) return SQLITE_NOMEM_;
        if (!tt::try_hash_insert_probe(g_auto_ext_map)) {
            g_auto_ext_pool.release(raw);
            return SQLITE_NOMEM_;
        }
        tramp = reinterpret_cast<HostAutoExtEntry>(raw);
        g_auto_ext_map.emplace(fn, tramp);
        __atomic_add_fetch(&g_tramp_live, 1u, __ATOMIC_RELEASE);
    }
    int r = h->auto_extension(tramp);
    if (r != SQLITE_OK_) {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        auto it = g_auto_ext_map.find(fn);
        if (it != g_auto_ext_map.end() && it->second == tramp) {
            g_auto_ext_map.erase(it);
            __atomic_sub_fetch(&g_tramp_live, 1u, __ATOMIC_RELAXED);
        }
        g_auto_ext_pool.release(reinterpret_cast<void *>(tramp));
    }
    return r;
}

static WINAPI int tt_sqlite3_autovacuum_pages(sqlite3 *db, GuestAutovacCb xCallback, void *pArg, GuestDestructor xDestructor)
{
    auto *h = sq();
    if (!h->autovacuum_pages || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(xCallback) || !cb_fn_ok(xDestructor)) return SQLITE_MISUSE_;
    if (!xCallback) {
        return h->autovacuum_pages(db, nullptr, nullptr, nullptr);
    }
    auto *ctx = new (std::nothrow) AutovacCtx{ xCallback, xDestructor, pArg };
    if (!ctx) return SQLITE_NOMEM_;
    int r = h->autovacuum_pages(db, sysv_autovac_tramp, ctx, sysv_autovac_dtor);
    if (r != SQLITE_OK_) delete ctx;
    return r;
}

static WINAPI int tt_sqlite3_backup_finish(sqlite3_backup *p)
{
    auto *h = sq();
    if (!p) return SQLITE_OK_;
    if (!sq_unreg(p, SQ_KIND_BACKUP)) return SQLITE_MISUSE_;
    return h->backup_finish ? h->backup_finish(p) : SQLITE_OK_;
}

static WINAPI sqlite3_backup *tt_sqlite3_backup_init(sqlite3 *pDest, const char *zDestName, sqlite3 *pSource, const char *zSourceName)
{
    auto *h = sq();
    if (!h->backup_init || !sq_valid(pDest, SQ_KIND_DB) || !sq_valid(pSource, SQ_KIND_DB) ||
        !zDestName || !zSourceName || !probe_cstr_opt(zDestName) || !probe_cstr_opt(zSourceName))
        return nullptr;
    sqlite3_backup *b = h->backup_init(pDest, zDestName, pSource, zSourceName);
    if (b) sq_reg(b, SQ_KIND_BACKUP);
    return b;
}

static WINAPI int tt_sqlite3_backup_pagecount(sqlite3_backup *p)
{
    auto *h = sq();
    return (h->backup_pagecount && sq_valid(p, SQ_KIND_BACKUP)) ? h->backup_pagecount(p) : 0;
}

static WINAPI int tt_sqlite3_backup_remaining(sqlite3_backup *p)
{
    auto *h = sq();
    return (h->backup_remaining && sq_valid(p, SQ_KIND_BACKUP)) ? h->backup_remaining(p) : 0;
}

static WINAPI int tt_sqlite3_backup_step(sqlite3_backup *p, int nPage)
{
    auto *h = sq();
    return (h->backup_step && sq_valid(p, SQ_KIND_BACKUP)) ? h->backup_step(p, nPage) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_bind_blob(sqlite3_stmt *stmt, int idx, const void *val, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->bind_blob || !sq_valid(stmt, SQ_KIND_STMT)) return SQLITE_MISUSE_;
    if (val && n > 0 && !probe_in_ptr(val, static_cast<size_t>(n))) return SQLITE_MISUSE_;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) return dr;
    return h->bind_blob(stmt, idx, val, n, hd);
}

static WINAPI int tt_sqlite3_bind_blob64(sqlite3_stmt *stmt, int idx, const void *val, sqlite3_uint64 n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->bind_blob64 || !sq_valid(stmt, SQ_KIND_STMT)) return SQLITE_MISUSE_;
    if (val && n > 0 && n <= (1ull << 30) && !probe_in_ptr(val, static_cast<size_t>(n))) return SQLITE_MISUSE_;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) return dr;
    return h->bind_blob64(stmt, idx, val, n, hd);
}

static WINAPI int tt_sqlite3_bind_double(sqlite3_stmt *stmt, int idx, double val)
{
    auto *h = sq();
    return (h->bind_double && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_double(stmt, idx, val) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_bind_int(sqlite3_stmt *stmt, int idx, int val)
{
    auto *h = sq();
    return (h->bind_int && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_int(stmt, idx, val) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_bind_int64(sqlite3_stmt *stmt, int idx, sqlite3_int64 val)
{
    auto *h = sq();
    return (h->bind_int64 && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_int64(stmt, idx, val) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_bind_null(sqlite3_stmt *stmt, int idx)
{
    auto *h = sq();
    return (h->bind_null && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_null(stmt, idx) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_bind_parameter_count(sqlite3_stmt *stmt)
{
    auto *h = sq();
    return (h->bind_parameter_count && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_parameter_count(stmt) : 0;
}

static WINAPI int tt_sqlite3_bind_parameter_index(sqlite3_stmt *stmt, const char *zName)
{
    auto *h = sq();
    if (!h->bind_parameter_index || !sq_valid(stmt, SQ_KIND_STMT) || !probe_cstr_opt(zName)) return 0;
    return h->bind_parameter_index(stmt, zName);
}

static WINAPI const char *tt_sqlite3_bind_parameter_name(sqlite3_stmt *stmt, int idx)
{
    auto *h = sq();
    return (h->bind_parameter_name && sq_valid(stmt, SQ_KIND_STMT)) ? sq_guest_cstr(h->bind_parameter_name(stmt, idx)) : nullptr;
}

static WINAPI int tt_sqlite3_bind_pointer(sqlite3_stmt *stmt, int idx, void *p, const char *type, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->bind_pointer || !sq_valid(stmt, SQ_KIND_STMT) || !probe_cstr_opt(type)) return SQLITE_MISUSE_;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) return dr;
    return h->bind_pointer(stmt, idx, p, type, hd);
}

static WINAPI int tt_sqlite3_bind_text(sqlite3_stmt *stmt, int idx, const char *val, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->bind_text || !sq_valid(stmt, SQ_KIND_STMT)) return SQLITE_MISUSE_;
    if (val && !probe_cstr_n(val, n)) return SQLITE_MISUSE_;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) return dr;
    return h->bind_text(stmt, idx, val, n, hd);
}

static WINAPI int tt_sqlite3_bind_text16(sqlite3_stmt *stmt, int idx, const void *val, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->bind_text16 || !sq_valid(stmt, SQ_KIND_STMT)) return SQLITE_MISUSE_;
    if (val && !probe_wstr_n(val, n)) return SQLITE_MISUSE_;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) return dr;
    return h->bind_text16(stmt, idx, val, n, hd);
}

static WINAPI int tt_sqlite3_bind_text64(sqlite3_stmt *stmt, int idx, const char *val, sqlite3_uint64 n, GuestDestructor xDel, unsigned char enc)
{
    auto *h = sq();
    if (!h->bind_text64 || !sq_valid(stmt, SQ_KIND_STMT)) return SQLITE_MISUSE_;
    if (val && n > 0 && n <= (1ull << 30)) {
        size_t len = 0;
        if (!tt_safe_strnlen(val, 1, static_cast<size_t>(n), &len)) return SQLITE_MISUSE_;
    }
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) return dr;
    return h->bind_text64(stmt, idx, val, n, hd, enc);
}

static WINAPI int tt_sqlite3_bind_value(sqlite3_stmt *stmt, int idx, const sqlite3_value *val)
{
    auto *h = sq();
    return (h->bind_value && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_value(stmt, idx, val) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_bind_zeroblob(sqlite3_stmt *stmt, int idx, int n)
{
    auto *h = sq();
    return (h->bind_zeroblob && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_zeroblob(stmt, idx, n) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_bind_zeroblob64(sqlite3_stmt *stmt, int idx, sqlite3_uint64 n)
{
    auto *h = sq();
    return (h->bind_zeroblob64 && sq_valid(stmt, SQ_KIND_STMT)) ? h->bind_zeroblob64(stmt, idx, n) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_blob_bytes(sqlite3_blob *p)
{
    auto *h = sq();
    return (h->blob_bytes && sq_valid(p, SQ_KIND_BLOB)) ? h->blob_bytes(p) : 0;
}

static WINAPI int tt_sqlite3_blob_close(sqlite3_blob *p)
{
    auto *h = sq();
    if (!p) return SQLITE_OK_;
    if (!h->blob_close || !sq_unreg(p, SQ_KIND_BLOB)) return SQLITE_MISUSE_;
    return h->blob_close(p);
}

static WINAPI int tt_sqlite3_blob_open(sqlite3 *db, const char *zDb, const char *zTable, const char *zCol, sqlite3_int64 iRow, int flags, sqlite3_blob **ppBlob)
{
    auto *h = sq();
    if (!h->blob_open || !sq_valid(db, SQ_KIND_DB) || !ppBlob || !probe_out_ptr(ppBlob, sizeof(*ppBlob))) return SQLITE_MISUSE_;
    if (!probe_cstr_opt(zDb) || !probe_cstr_opt(zTable) || !probe_cstr_opt(zCol)) return SQLITE_MISUSE_;
    int r = h->blob_open(db, zDb, zTable, zCol, iRow, flags, ppBlob);
    if (r == SQLITE_OK_ && *ppBlob) sq_reg(*ppBlob, SQ_KIND_BLOB);
    return r;
}

static WINAPI int tt_sqlite3_blob_read(sqlite3_blob *p, void *z, int n, int iOffset)
{
    auto *h = sq();
    if (!h->blob_read || !sq_valid(p, SQ_KIND_BLOB)) return SQLITE_MISUSE_;
    if (n > 0 && (!z || !probe_out_ptr(z, static_cast<size_t>(n)))) return SQLITE_MISUSE_;
    return h->blob_read(p, z, n, iOffset);
}

static WINAPI int tt_sqlite3_blob_reopen(sqlite3_blob *p, sqlite3_int64 iRow)
{
    auto *h = sq();
    return (h->blob_reopen && sq_valid(p, SQ_KIND_BLOB)) ? h->blob_reopen(p, iRow) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_blob_write(sqlite3_blob *p, const void *z, int n, int iOffset)
{
    auto *h = sq();
    if (!h->blob_write || !sq_valid(p, SQ_KIND_BLOB)) return SQLITE_MISUSE_;
    if (n > 0 && (!z || !probe_in_ptr(z, static_cast<size_t>(n)))) return SQLITE_MISUSE_;
    return h->blob_write(p, z, n, iOffset);
}

static WINAPI int tt_sqlite3_busy_handler(sqlite3 *db, GuestBusyCb cb, void *arg)
{
    auto *h = sq();
    if (!h->busy_handler || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return SQLITE_MISUSE_;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return SQLITE_NOMEM_;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        hk->busy_cb = cb;
        hk->busy_arg = arg;
    }
    return h->busy_handler(db, cb ? sysv_busy_tramp : nullptr, cb ? db : nullptr);
}

static WINAPI int tt_sqlite3_busy_timeout(sqlite3 *db, int ms)
{
    auto *h = sq();
    return (h->busy_timeout && sq_valid(db, SQ_KIND_DB)) ? h->busy_timeout(db, ms) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_cancel_auto_extension(void (WINAPI *xEntryPoint)(void))
{
    auto *h = sq();
    if (!h->cancel_auto_extension || !xEntryPoint) return 0;
    auto fn = reinterpret_cast<GuestAutoExtCb>(xEntryPoint);
    tt::SysvScopedLock op_lk(g_auto_ext_op_mutex);
    HostAutoExtEntry tramp = nullptr;
    {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        auto it = g_auto_ext_map.find(fn);
        if (it == g_auto_ext_map.end()) return 0;
        tramp = it->second;
        g_auto_ext_map.erase(it);
        __atomic_sub_fetch(&g_tramp_live, 1u, __ATOMIC_RELAXED);
    }
    int r = h->cancel_auto_extension(tramp);
    {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        bool busy = __atomic_load_n(&g_auto_ext_open_inflight, __ATOMIC_SEQ_CST) != 0;
        g_auto_ext_pool.release(reinterpret_cast<void *>(tramp), busy);
        if (!busy) g_auto_ext_pool.drain_retired();
    }
    return r;
}

static WINAPI int tt_sqlite3_changes(sqlite3 *db)
{
    auto *h = sq();
    return (h->changes && sq_valid(db, SQ_KIND_DB)) ? h->changes(db) : 0;
}

static WINAPI sqlite3_int64 tt_sqlite3_changes64(sqlite3 *db)
{
    auto *h = sq();
    if (!sq_valid(db, SQ_KIND_DB)) return 0;
    if (h->changes64) return h->changes64(db);
    return h->changes ? h->changes(db) : 0;
}

static WINAPI int tt_sqlite3_clear_bindings(sqlite3_stmt *stmt)
{
    auto *h = sq();
    return (h->clear_bindings && sq_valid(stmt, SQ_KIND_STMT)) ? h->clear_bindings(stmt) : SQLITE_MISUSE_;
}

static WINAPI int tt_sqlite3_close(sqlite3 *db)
{
    auto *h = sq();
    if (!db) return SQLITE_OK_;
    if (!h->close) return SQLITE_OK_;
    uint64_t gen = 0;
    if (!sq_begin_close(db, &gen)) return SQLITE_MISUSE_;
    sqlite3_mutex *dm = h->db_mutex ? h->db_mutex(db) : nullptr;
    uint64_t dm_gen = dm ? sq_get_gen(dm, SQ_KIND_MUTEX_DB) : 0;
    int r = h->close(db);
    sq_end_close(db, gen, dm, dm_gen, r == SQLITE_OK_);
    if (r == SQLITE_OK_) erase_db_hooks(db);
    return r;
}

static WINAPI int tt_sqlite3_close_v2(sqlite3 *db)
{
    auto *h = sq();
    if (!db) return SQLITE_OK_;
    if (!h->close_v2) return SQLITE_OK_;
    if (!sq_unreg(db, SQ_KIND_DB)) return SQLITE_MISUSE_;
    /* Attach a sentinel collation destructor right before close_v2 when db has hooks:
     * SQLite invokes collation xDestroy inside sqlite3LeaveMutexAndCloseZombie() at
     * true connection destruction (immediately if no unfinalized objects exist, or
     * deferred until the final zombie statement/blob/backup is finalized/closed). */
    bool sentinel_ok = false;
    bool has_hooks = false;
    if (db && g_hooks_count.load(std::memory_order_acquire) != 0) {
        HookShard &sh = hook_shard(db);
        SqRef<DbHooks> hk;
        bool need_attach = false;
        {
            tt::SysvScopedWrLock lk(sh.lock);
            auto it = sh.map.find(db);
            if (it != sh.map.end()) {
                has_hooks = true;
                hk = it->second;
                if (!hk->zombie_sentinel_attached) {
                    hk->zombie_sentinel_attached = true;
                    need_attach = true;
                } else {
                    sentinel_ok = true;
                }
            }
        }
        if (need_attach && h->create_collation_v2) {
            if (h->create_collation_v2(db, "\x01__tt_zombie_life", 1 /* SQLITE_UTF8 */, db,
                                       sysv_zombie_dummy_coll, sysv_db_hooks_cleanup) == SQLITE_OK_) {
                sentinel_ok = true;
            } else {
                tt::SysvScopedWrLock lk(sh.lock);
                hk->zombie_sentinel_attached = false;
            }
        }
    }
    bool no_stmts = (has_hooks && !sentinel_ok && db && h->next_stmt && h->next_stmt(db, nullptr) == nullptr);
    sqlite3_mutex *dm = h->db_mutex ? h->db_mutex(db) : nullptr;
    bool dm_unreg = dm && sq_unreg(dm, SQ_KIND_MUTEX_DB);
    int r = h->close_v2(db);
    if (r == SQLITE_OK_) {
        if (no_stmts) erase_db_hooks(db);
    } else {
        sq_reg(db, SQ_KIND_DB);
        if (dm_unreg) sq_reg(dm, SQ_KIND_MUTEX_DB);
    }
    return r;
}

static WINAPI int tt_sqlite3_collation_needed(sqlite3 *db, void *arg, GuestCollNeededCb cb)
{
    auto *h = sq();
    if (!h->collation_needed || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return SQLITE_MISUSE_;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return SQLITE_NOMEM_;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        hk->coll_needed_cb = cb;
        hk->coll_needed_arg = arg;
    }
    return h->collation_needed(db, cb ? db : nullptr, cb ? sysv_coll_needed_tramp : nullptr);
}

static WINAPI int tt_sqlite3_collation_needed16(sqlite3 *db, void *arg, GuestCollNeeded16Cb cb)
{
    auto *h = sq();
    if (!h->collation_needed16 || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return SQLITE_MISUSE_;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return SQLITE_NOMEM_;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        hk->coll_needed16_cb = cb;
        hk->coll_needed16_arg = arg;
    }
    return h->collation_needed16(db, cb ? db : nullptr, cb ? sysv_coll_needed16_tramp : nullptr);
}

static WINAPI const void *tt_sqlite3_column_blob(sqlite3_stmt *s, int c) { auto *h = sq(); if (!h->column_blob || !sq_valid(s, SQ_KIND_STMT)) return nullptr; const void *p = h->column_blob(s, c); return sq_guest_blob(p, h->column_bytes ? h->column_bytes(s, c) : 0); }
static WINAPI int tt_sqlite3_column_bytes(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_bytes && sq_valid(s, SQ_KIND_STMT)) ? h->column_bytes(s, c) : 0; }
static WINAPI int tt_sqlite3_column_bytes16(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_bytes16 && sq_valid(s, SQ_KIND_STMT)) ? h->column_bytes16(s, c) : 0; }
static WINAPI int tt_sqlite3_column_count(sqlite3_stmt *s) { auto *h = sq(); return (h->column_count && sq_valid(s, SQ_KIND_STMT)) ? h->column_count(s) : 0; }
static WINAPI const char *tt_sqlite3_column_database_name(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_database_name && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_cstr(h->column_database_name(s, c)) : nullptr; }
static WINAPI const void *tt_sqlite3_column_database_name16(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_database_name16 && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_wstr(h->column_database_name16(s, c)) : nullptr; }
static WINAPI const char *tt_sqlite3_column_decltype(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_decltype && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_cstr(h->column_decltype(s, c)) : nullptr; }
static WINAPI const void *tt_sqlite3_column_decltype16(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_decltype16 && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_wstr(h->column_decltype16(s, c)) : nullptr; }
static WINAPI double tt_sqlite3_column_double(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_double && sq_valid(s, SQ_KIND_STMT)) ? h->column_double(s, c) : 0.0; }
static WINAPI int tt_sqlite3_column_int(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_int && sq_valid(s, SQ_KIND_STMT)) ? h->column_int(s, c) : 0; }
static WINAPI sqlite3_int64 tt_sqlite3_column_int64(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_int64 && sq_valid(s, SQ_KIND_STMT)) ? h->column_int64(s, c) : 0; }
static WINAPI const char *tt_sqlite3_column_name(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_name && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_cstr(h->column_name(s, c)) : nullptr; }
static WINAPI const void *tt_sqlite3_column_name16(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_name16 && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_wstr(h->column_name16(s, c)) : nullptr; }
static WINAPI const char *tt_sqlite3_column_origin_name(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_origin_name && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_cstr(h->column_origin_name(s, c)) : nullptr; }
static WINAPI const void *tt_sqlite3_column_origin_name16(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_origin_name16 && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_wstr(h->column_origin_name16(s, c)) : nullptr; }
static WINAPI const char *tt_sqlite3_column_table_name(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_table_name && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_cstr(h->column_table_name(s, c)) : nullptr; }
static WINAPI const void *tt_sqlite3_column_table_name16(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_table_name16 && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_wstr(h->column_table_name16(s, c)) : nullptr; }
static WINAPI const unsigned char *tt_sqlite3_column_text(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_text && sq_valid(s, SQ_KIND_STMT)) ? reinterpret_cast<const unsigned char *>(sq_guest_cstr(reinterpret_cast<const char *>(h->column_text(s, c)))) : nullptr; }
static WINAPI const void *tt_sqlite3_column_text16(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_text16 && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_wstr(h->column_text16(s, c)) : nullptr; }
static WINAPI int tt_sqlite3_column_type(sqlite3_stmt *s, int c) { auto *h = sq(); return (h->column_type && sq_valid(s, SQ_KIND_STMT)) ? h->column_type(s, c) : 5 /* SQLITE_NULL */; }
static WINAPI sqlite3_value *tt_sqlite3_column_value(sqlite3_stmt *s, int c) { auto *h = sq(); if (!h->column_value || (s && !sq_valid(s, SQ_KIND_STMT))) return nullptr; return h->column_value(s, c); }

static WINAPI void *tt_sqlite3_commit_hook(sqlite3 *db, GuestCommitCb cb, void *arg)
{
    auto *h = sq();
    if (!h->commit_hook || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return nullptr;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return nullptr;
    void *prev = nullptr;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        prev = hk->commit_arg;
        hk->commit_cb = cb;
        hk->commit_arg = arg;
    }
    h->commit_hook(db, cb ? sysv_commit_tramp : nullptr, cb ? db : nullptr);
    return prev;
}

static WINAPI const char *tt_sqlite3_compileoption_get(int n) { auto *h = sq(); return h->compileoption_get ? sq_guest_cstr(h->compileoption_get(n)) : nullptr; }
static WINAPI int tt_sqlite3_compileoption_used(const char *zOpt)
{
    auto *h = sq();
    if (!h->compileoption_used || !probe_cstr_opt(zOpt)) return 0;
    return h->compileoption_used(zOpt);
}
static WINAPI int tt_sqlite3_complete(const char *sql)
{
    auto *h = sq();
    if (!h->complete || !sql || !probe_cstr_opt(sql)) return 0;
    return h->complete(sql);
}
static WINAPI int tt_sqlite3_complete16(const void *sql)
{
    auto *h = sq();
    if (!h->complete16) return 0;
    if (!sql) return SQLITE_NOMEM_;
    if (!probe_wstr_opt(sql)) return 0;
    return h->complete16(sql);
}

static CDECL int tt_sqlite3_config(int op, ...)
{
    auto *h = sq();
    if (!h->config) return SQLITE_ERROR_;
    tt_va_list ap;
    tt_va_start(ap, op);
    int r = SQLITE_ERROR_;
    switch (op) {
    case 1: /* SQLITE_CONFIG_SINGLETHREAD */
    case 2: /* SQLITE_CONFIG_MULTITHREAD */
    case 3: /* SQLITE_CONFIG_SERIALIZED */
        r = h->config(op);
        break;
    case 6: /* SQLITE_CONFIG_SCRATCH (deprecated no-op) */
    case 14: /* SQLITE_CONFIG_PCACHE (deprecated no-op) */
    case 15: /* SQLITE_CONFIG_GETPCACHE (deprecated no-op) */
        r = SQLITE_OK_;
        break;
    case 7: /* SQLITE_CONFIG_PAGECACHE (void*, int sz, int N) */
    case 8: /* SQLITE_CONFIG_HEAP (void*, int nByte, int minAlloc) */
    {
        void *buf = __builtin_va_arg(ap, void *);
        int a1 = __builtin_va_arg(ap, int);
        int a2 = __builtin_va_arg(ap, int);
        r = h->config(op, buf, a1, a2);
        break;
    }
    case 9:  /* SQLITE_CONFIG_MEMSTATUS (int) */
    case 17: /* SQLITE_CONFIG_URI (int) */
    case 20: /* SQLITE_CONFIG_COVERING_INDEX_SCAN (int) */
    case 23: /* SQLITE_CONFIG_WIN32_HEAPSIZE (int) */
    case 26: /* SQLITE_CONFIG_STMTJRNL_SPILL (int) */
    case 27: /* SQLITE_CONFIG_SMALL_MALLOC (int) */
    case 28: /* SQLITE_CONFIG_SORTERREF_SIZE (int) */
    {
        int v = __builtin_va_arg(ap, int);
        r = h->config(op, v);
        break;
    }
    case 25: /* SQLITE_CONFIG_PMASZ (unsigned int) */
    {
        unsigned int v = __builtin_va_arg(ap, unsigned int);
        r = h->config(op, v);
        break;
    }
    case 13: /* SQLITE_CONFIG_LOOKASIDE (int, int) */
    {
        int sz = __builtin_va_arg(ap, int);
        int cnt = __builtin_va_arg(ap, int);
        r = h->config(op, sz, cnt);
        break;
    }
    case 16: /* SQLITE_CONFIG_LOG (xLog, void*) */
    {
        GuestLogCb cb = __builtin_va_arg(ap, GuestLogCb);
        void *arg = __builtin_va_arg(ap, void *);
        if (!cb_fn_ok(cb)) { r = SQLITE_MISUSE_; break; }
        {
            tt::SysvScopedLock lk(g_global_cb_mutex);
            g_log_cb = cb;
            g_log_arg = arg;
        }
        r = h->config(op, cb ? sysv_log_tramp : nullptr, nullptr);
        break;
    }
    case 22: /* SQLITE_CONFIG_MMAP_SIZE (sqlite3_int64, sqlite3_int64) */
    {
        sqlite3_int64 defSz = __builtin_va_arg(ap, sqlite3_int64);
        sqlite3_int64 maxSz = __builtin_va_arg(ap, sqlite3_int64);
        r = h->config(op, defSz, maxSz);
        break;
    }
    case 29: /* SQLITE_CONFIG_MEMDB_MAXSIZE (sqlite3_int64) */
    {
        sqlite3_int64 maxSz = __builtin_va_arg(ap, sqlite3_int64);
        r = h->config(op, maxSz);
        break;
    }
    case 24: /* SQLITE_CONFIG_PCACHE_HDRSZ (int*) */
    case 30: /* SQLITE_CONFIG_ROWID_IN_VIEW (int*) */
    {
        int *pOut = __builtin_va_arg(ap, int *);
        if (!pOut || !probe_out_ptr(pOut, sizeof(int))) r = SQLITE_MISUSE_;
        else r = h->config(op, pOut);
        break;
    }
    default:
        /* Unknown or custom vtable-struct opcodes (MALLOC/MUTEX/PCACHE2/SQLLOG) cannot safely cross ABI */
        r = SQLITE_ERROR_;
        break;
    }
    tt_va_end(ap);
    return r;
}

static WINAPI sqlite3 *tt_sqlite3_context_db_handle(sqlite3_context *ctx)
{
    auto *h = sq();
    return (h->context_db_handle && ctx) ? h->context_db_handle(ctx) : nullptr;
}

static WINAPI int tt_sqlite3_create_collation(sqlite3 *db, const char *zName, int eTextRep, void *pArg, GuestCollCmpCb xCompare)
{
    auto *h = sq();
    if (!h->create_collation_v2 || !sq_valid(db, SQ_KIND_DB) || !zName || !probe_cstr_opt(zName) || !cb_fn_ok(xCompare)) return SQLITE_MISUSE_;
    if (!xCompare) return h->create_collation_v2(db, zName, eTextRep, nullptr, nullptr, nullptr);
    auto *cc = new (std::nothrow) CollCtx{ xCompare, nullptr, pArg };
    if (!cc) return SQLITE_NOMEM_;
    int r = h->create_collation_v2(db, zName, eTextRep, cc, sysv_coll_cmp, sysv_coll_dtor);
    if (r != SQLITE_OK_) delete cc;
    return r;
}

static WINAPI int tt_sqlite3_create_collation16(sqlite3 *db, const void *zName, int eTextRep, void *pArg, GuestCollCmpCb xCompare)
{
    if (!sq_valid(db, SQ_KIND_DB) || !zName || !probe_wstr_opt(zName) || !cb_fn_ok(xCompare)) return SQLITE_MISUSE_;
    tt::U8 u8(static_cast<const WCHAR *>(zName));
    if (!u8.c_str()) return SQLITE_NOMEM_;
    return tt_sqlite3_create_collation(db, u8.c_str(), eTextRep, pArg, xCompare);
}

static WINAPI int tt_sqlite3_create_collation_v2(sqlite3 *db, const char *zName, int eTextRep, void *pArg, GuestCollCmpCb xCompare, GuestDestructor xDestroy)
{
    auto *h = sq();
    if (!h->create_collation_v2 || !sq_valid(db, SQ_KIND_DB) || !zName || !probe_cstr_opt(zName) || !cb_fn_ok(xCompare) || !cb_fn_ok(xDestroy)) return SQLITE_MISUSE_;
    if (!xCompare) {
        /* Removing a collation: host SQLite invokes the previous collation's destructor if any;
         * SQLite never invokes the newly-passed xDestroy when xCompare == NULL or on error. */
        return h->create_collation_v2(db, zName, eTextRep, nullptr, nullptr, nullptr);
    }
    auto *cc = new (std::nothrow) CollCtx{ xCompare, xDestroy, pArg };
    if (!cc) return SQLITE_NOMEM_;
    int r = h->create_collation_v2(db, zName, eTextRep, cc, sysv_coll_cmp, sysv_coll_dtor);
    if (r != SQLITE_OK_) {
        /* Per SQLite spec, xDestroy is NOT called on create_collation_v2 failure (caller frees pArg). */
        delete cc;
    }
    return r;
}

static WINAPI sqlite3_filename tt_sqlite3_create_filename(const char *zDb, const char *zJournal, const char *zWal, int nParam, const char **azParam)
{
    auto *h = sq();
    if (!h->create_filename || !probe_cstr_opt(zDb) || !probe_cstr_opt(zJournal) || !probe_cstr_opt(zWal)) return nullptr;
    if (nParam < 0) return nullptr;
    if (nParam > 0) {
        size_t nslots = 0, nbytes = 0;
        if (!tt::checked_mul<size_t>(static_cast<size_t>(nParam), 2, &nslots) ||
            !tt::checked_mul<size_t>(nslots, sizeof(const char *), &nbytes) ||
            !azParam || !probe_in_ptr(azParam, nbytes)) {
            return nullptr;
        }
        for (size_t i = 0; i < nslots; ++i) {
            if (!probe_cstr_opt(azParam[i])) return nullptr;
        }
    }
    sqlite3_filename f = h->create_filename(zDb, zJournal, zWal, nParam, azParam);
    if (f) sq_reg(f, SQ_KIND_FNAME);
    return f;
}

static WINAPI int tt_sqlite3_create_function_v2(
    sqlite3 *db, const char *zFuncName, int nArg, int eTextRep, void *pApp,
    GuestFuncCb xFunc, GuestFuncCb xStep, GuestFinalCb xFinal, GuestDestructor xDestroy)
{
    auto *h = sq();
    if (!h->create_function_v2 || !sq_valid(db, SQ_KIND_DB) || !zFuncName || !probe_cstr_opt(zFuncName) ||
        !cb_fn_ok(xFunc) || !cb_fn_ok(xStep) || !cb_fn_ok(xFinal) || !cb_fn_ok(xDestroy)) return SQLITE_MISUSE_;
    if (!xFunc && !xStep && !xFinal) {
        int r = h->create_function_v2(db, zFuncName, nArg, eTextRep, nullptr, nullptr, nullptr, nullptr, nullptr);
        if (xDestroy) { tt::AppCall app; xDestroy(pApp); }
        return r;
    }
    auto *fc = new (std::nothrow) FuncCtx();
    if (!fc) return SQLITE_NOMEM_;
    fc->guest_pApp = pApp;
    fc->xFunc = xFunc;
    fc->xStep = xStep;
    fc->xFinal = xFinal;
    fc->xDestroy = xDestroy;
    {
        tt::SysvScopedLock lk(g_func_ctx_mutex);
        if (!tt::try_hash_insert_probe(g_func_ctx_set)) { lk.unlock(); delete fc; return SQLITE_NOMEM_; }
        g_func_ctx_set.insert(fc);
    }
    int r = h->create_function_v2(
        db, zFuncName, nArg, eTextRep, fc,
        xFunc ? sysv_func_xFunc : nullptr,
        xStep ? sysv_func_xStep : nullptr,
        xFinal ? sysv_func_xFinal : nullptr,
        sysv_func_xDestroy);
    /* Note: sqlite3_create_function_v2 calls xDestroy itself on error, which cleans up fc. */
    return r;
}

static WINAPI int tt_sqlite3_create_function(
    sqlite3 *db, const char *zFuncName, int nArg, int eTextRep, void *pApp,
    GuestFuncCb xFunc, GuestFuncCb xStep, GuestFinalCb xFinal)
{
    return tt_sqlite3_create_function_v2(db, zFuncName, nArg, eTextRep, pApp, xFunc, xStep, xFinal, nullptr);
}

static WINAPI int tt_sqlite3_create_function16(
    sqlite3 *db, const void *zFuncName, int nArg, int eTextRep, void *pApp,
    GuestFuncCb xFunc, GuestFuncCb xStep, GuestFinalCb xFinal)
{
    if (!zFuncName || !probe_wstr_opt(zFuncName)) return SQLITE_MISUSE_;
    tt::U8 u8(static_cast<const WCHAR *>(zFuncName));
    if (!u8.c_str()) return SQLITE_NOMEM_;
    return tt_sqlite3_create_function_v2(db, u8.c_str(), nArg, eTextRep, pApp, xFunc, xStep, xFinal, nullptr);
}

static WINAPI int tt_sqlite3_create_module_v2(sqlite3 *db, const char *zName, const GuestSqlite3Module *p, void *pClientData, GuestDestructor xDestroy)
{
    auto *h = sq();
    if (!h->create_module_v2 || !sq_valid(db, SQ_KIND_DB) || !zName || !probe_cstr_opt(zName) || !cb_fn_ok(xDestroy)) return SQLITE_MISUSE_;
    if (!p) {
        int r = h->create_module_v2(db, zName, nullptr, nullptr, nullptr);
        if (xDestroy) { tt::AppCall app; xDestroy(pClientData); }
        return r;
    }
    if (!tt_mem_readable(p, offsetof(GuestSqlite3Module, xRename) + sizeof(void *))) return SQLITE_MISUSE_;

    auto *mw = new (std::nothrow) ModWrap();
    if (!mw) return SQLITE_NOMEM_;
    memset(&mw->guest_mod, 0, sizeof(mw->guest_mod));
    int ver = 0;
    tt_read_once(ver, &p->iVersion);
    size_t copy_sz = ver >= 4 ? sizeof(GuestSqlite3Module)
                   : ver >= 3 ? offsetof(GuestSqlite3Module, xIntegrity)
                   : ver >= 2 ? offsetof(GuestSqlite3Module, xShadowName)
                   : offsetof(GuestSqlite3Module, xSavepoint);
    if (!tt_mem_readable(p, copy_sz)) { delete mw; return SQLITE_MISUSE_; }
    memcpy(&mw->guest_mod, p, copy_sz);
    mw->guest_mod.iVersion = ver;
    const auto &gm = mw->guest_mod;
    if (!cb_fn_ok(gm.xCreate) || !cb_fn_ok(gm.xConnect) || !cb_fn_ok(gm.xBestIndex) ||
        !cb_fn_ok(gm.xDisconnect) || !cb_fn_ok(gm.xDestroy) || !cb_fn_ok(gm.xOpen) ||
        !cb_fn_ok(gm.xClose) || !cb_fn_ok(gm.xFilter) || !cb_fn_ok(gm.xNext) ||
        !cb_fn_ok(gm.xEof) || !cb_fn_ok(gm.xColumn) || !cb_fn_ok(gm.xRowid) ||
        !cb_fn_ok(gm.xUpdate) || !cb_fn_ok(gm.xBegin) || !cb_fn_ok(gm.xSync) ||
        !cb_fn_ok(gm.xCommit) || !cb_fn_ok(gm.xRollback) || !cb_fn_ok(gm.xFindFunction) ||
        !cb_fn_ok(gm.xRename) ||
        (ver >= 2 && (!cb_fn_ok(gm.xSavepoint) || !cb_fn_ok(gm.xRelease) || !cb_fn_ok(gm.xRollbackTo))) ||
        (ver >= 3 && !cb_fn_ok(gm.xShadowName)) ||
        (ver >= 4 && !cb_fn_ok(gm.xIntegrity))) {
        delete mw;
        return SQLITE_MISUSE_;
    }
    mw->guest_client = pClientData;
    mw->guest_dtor = xDestroy;

    HostSqlite3Module &hm = mw->host_mod;
    hm.iVersion = std::min(mw->guest_mod.iVersion, 4);
    if (mw->guest_mod.xCreate) hm.xCreate = sysv_vtab_create;
    if (mw->guest_mod.xConnect) hm.xConnect = sysv_vtab_connect;
    if (mw->guest_mod.xBestIndex) hm.xBestIndex = sysv_vtab_best_index;
    if (mw->guest_mod.xDisconnect) hm.xDisconnect = sysv_vtab_disconnect;
    if (mw->guest_mod.xDestroy) hm.xDestroy = sysv_vtab_destroy;
    if (mw->guest_mod.xOpen) hm.xOpen = sysv_vtab_open;
    if (mw->guest_mod.xClose) hm.xClose = sysv_vtab_close;
    if (mw->guest_mod.xFilter) hm.xFilter = sysv_vtab_filter;
    if (mw->guest_mod.xNext) hm.xNext = sysv_vtab_next;
    if (mw->guest_mod.xEof) hm.xEof = sysv_vtab_eof;
    if (mw->guest_mod.xColumn) hm.xColumn = sysv_vtab_column;
    if (mw->guest_mod.xRowid) hm.xRowid = sysv_vtab_rowid;
    if (mw->guest_mod.xUpdate) hm.xUpdate = sysv_vtab_update;
    if (mw->guest_mod.xBegin) hm.xBegin = sysv_vtab_begin;
    if (mw->guest_mod.xSync) hm.xSync = sysv_vtab_sync;
    if (mw->guest_mod.xCommit) hm.xCommit = sysv_vtab_commit;
    if (mw->guest_mod.xRollback) hm.xRollback = sysv_vtab_rollback;
    if (mw->guest_mod.xFindFunction) hm.xFindFunction = sysv_vtab_find_function;
    if (mw->guest_mod.xRename) hm.xRename = sysv_vtab_rename;
    if (hm.iVersion >= 2) {
        if (mw->guest_mod.xSavepoint) hm.xSavepoint = sysv_vtab_savepoint;
        if (mw->guest_mod.xRelease) hm.xRelease = sysv_vtab_release;
        if (mw->guest_mod.xRollbackTo) hm.xRollbackTo = sysv_vtab_rollback_to;
    }
    if (hm.iVersion >= 3 && mw->guest_mod.xShadowName) {
        hm.xShadowName = alloc_shadow_tramp(mw->guest_mod.xShadowName);
    }
    if (hm.iVersion >= 4 && mw->guest_mod.xIntegrity) hm.xIntegrity = sysv_vtab_integrity;

    return h->create_module_v2(db, zName, &mw->host_mod, mw, sysv_vtab_mod_dtor);
}

static WINAPI int tt_sqlite3_create_module(sqlite3 *db, const char *zName, const GuestSqlite3Module *p, void *pClientData)
{
    return tt_sqlite3_create_module_v2(db, zName, p, pClientData, nullptr);
}

static WINAPI int tt_sqlite3_create_window_function(
    sqlite3 *db, const char *zFuncName, int nArg, int eTextRep, void *pApp,
    GuestFuncCb xStep, GuestFinalCb xFinal, GuestFinalCb xValue, GuestFuncCb xInverse, GuestDestructor xDestroy)
{
    auto *h = sq();
    if (!h->create_window_function || !sq_valid(db, SQ_KIND_DB) || !zFuncName || !probe_cstr_opt(zFuncName) ||
        !cb_fn_ok(xStep) || !cb_fn_ok(xFinal) || !cb_fn_ok(xValue) || !cb_fn_ok(xInverse) || !cb_fn_ok(xDestroy)) return SQLITE_MISUSE_;
    if (!xStep && !xFinal && !xValue && !xInverse) {
        int r = h->create_window_function(db, zFuncName, nArg, eTextRep, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        if (xDestroy) { tt::AppCall app; xDestroy(pApp); }
        return r;
    }
    auto *fc = new (std::nothrow) FuncCtx();
    if (!fc) return SQLITE_NOMEM_;
    fc->guest_pApp = pApp;
    fc->xStep = xStep;
    fc->xFinal = xFinal;
    fc->xValue = xValue;
    fc->xInverse = xInverse;
    fc->xDestroy = xDestroy;
    {
        tt::SysvScopedLock lk(g_func_ctx_mutex);
        if (!tt::try_hash_insert_probe(g_func_ctx_set)) { lk.unlock(); delete fc; return SQLITE_NOMEM_; }
        g_func_ctx_set.insert(fc);
    }
    return h->create_window_function(
        db, zFuncName, nArg, eTextRep, fc,
        xStep ? sysv_func_xStep : nullptr,
        xFinal ? sysv_func_xFinal : nullptr,
        xValue ? sysv_func_xValue : nullptr,
        xInverse ? sysv_func_xInverse : nullptr,
        sysv_func_xDestroy);
}

static WINAPI int tt_sqlite3_data_count(sqlite3_stmt *s) { auto *h = sq(); return (h->data_count && sq_valid(s, SQ_KIND_STMT)) ? h->data_count(s) : 0; }
static WINAPI sqlite3_file *tt_sqlite3_database_file_object(const char *zName)
{
    auto *h = sq();
    if (!h->database_file_object || !probe_cstr_opt(zName)) return nullptr;
    return h->database_file_object(zName);
}
static WINAPI int tt_sqlite3_db_cacheflush(sqlite3 *db) { auto *h = sq(); return (h->db_cacheflush && sq_valid(db, SQ_KIND_DB)) ? h->db_cacheflush(db) : SQLITE_MISUSE_; }

static CDECL int tt_sqlite3_db_config(sqlite3 *db, int op, ...)
{
    auto *h = sq();
    if (!h->db_config || !sq_valid(db, SQ_KIND_DB)) return SQLITE_MISUSE_;
    tt_va_list ap;
    tt_va_start(ap, op);
    int r = SQLITE_ERROR_;
    switch (op) {
    case 1000: /* SQLITE_DBCONFIG_MAINDBNAME */
    {
        const char *name = __builtin_va_arg(ap, const char *);
        r = probe_cstr_opt(name) ? h->db_config(db, op, name) : SQLITE_MISUSE_;
        break;
    }
    case 1001: /* SQLITE_DBCONFIG_LOOKASIDE */
    {
        void *buf = __builtin_va_arg(ap, void *);
        int sz = __builtin_va_arg(ap, int);
        int cnt = __builtin_va_arg(ap, int);
        r = h->db_config(db, op, buf, sz, cnt);
        break;
    }
    default:
        if (op >= 1002 && op <= 1023) {
            int val = __builtin_va_arg(ap, int);
            int *pOut = __builtin_va_arg(ap, int *);
            if (pOut && !probe_out_ptr(pOut, sizeof(int))) r = SQLITE_MISUSE_;
            else r = h->db_config(db, op, val, pOut);
        } else {
            r = SQLITE_ERROR_;
        }
        break;
    }
    tt_va_end(ap);
    return r;
}

static WINAPI sqlite3_filename tt_sqlite3_db_filename(sqlite3 *db, const char *zDbName)
{
    auto *h = sq();
    if (!h->db_filename || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zDbName)) return nullptr;
    return sq_guest_cstr(h->db_filename(db, zDbName));
}
static WINAPI sqlite3 *tt_sqlite3_db_handle(sqlite3_stmt *s) { auto *h = sq(); return (h->db_handle && sq_valid(s, SQ_KIND_STMT)) ? h->db_handle(s) : nullptr; }
static WINAPI sqlite3_mutex *tt_sqlite3_db_mutex(sqlite3 *db)
{
    auto *h = sq();
    if (!h->db_mutex || !sq_valid(db, SQ_KIND_DB)) return nullptr;
    sqlite3_mutex *m = h->db_mutex(db);
    if (m) sq_reg(m, SQ_KIND_MUTEX_DB);
    return m;
}
static WINAPI const char *tt_sqlite3_db_name(sqlite3 *db, int n) { auto *h = sq(); return (h->db_name && sq_valid(db, SQ_KIND_DB)) ? sq_guest_cstr(h->db_name(db, n)) : nullptr; }
static WINAPI int tt_sqlite3_db_readonly(sqlite3 *db, const char *zDbName)
{
    auto *h = sq();
    if (!h->db_readonly || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zDbName)) return -1;
    return h->db_readonly(db, zDbName);
}
static WINAPI int tt_sqlite3_db_release_memory(sqlite3 *db) { auto *h = sq(); return (h->db_release_memory && sq_valid(db, SQ_KIND_DB)) ? h->db_release_memory(db) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_db_status(sqlite3 *db, int op, int *pCur, int *pHi, int reset)
{
    auto *h = sq();
    if (!h->db_status || !sq_valid(db, SQ_KIND_DB) || !pCur || !pHi || !probe_out_ptr(pCur, sizeof(int)) || !probe_out_ptr(pHi, sizeof(int))) return SQLITE_MISUSE_;
    return h->db_status(db, op, pCur, pHi, reset);
}
static WINAPI int tt_sqlite3_db_status64(sqlite3 *db, int op, sqlite3_int64 *pCur, sqlite3_int64 *pHi, int reset)
{
    auto *h = sq();
    if (!sq_valid(db, SQ_KIND_DB) || !pCur || !pHi || !probe_out_ptr(pCur, sizeof(sqlite3_int64)) || !probe_out_ptr(pHi, sizeof(sqlite3_int64))) return SQLITE_MISUSE_;
    if (h->db_status64) return h->db_status64(db, op, pCur, pHi, reset);
    if (!h->db_status) return SQLITE_ERROR_;
    int c = 0, hi = 0;
    int r = h->db_status(db, op, &c, &hi, reset);
    if (r == SQLITE_OK_) {
        if (pCur) *pCur = c;
        if (pHi) *pHi = hi;
    }
    return r;
}
static WINAPI int tt_sqlite3_declare_vtab(sqlite3 *db, const char *zSQL)
{
    auto *h = sq();
    if (!h->declare_vtab || !sq_valid(db, SQ_KIND_DB) || !zSQL || !probe_cstr_opt(zSQL)) return SQLITE_MISUSE_;
    return h->declare_vtab(db, zSQL);
}
static WINAPI int tt_sqlite3_deserialize(sqlite3 *db, const char *zSchema, unsigned char *pData, sqlite3_int64 szDb, sqlite3_int64 szBuf, unsigned mFlags)
{
    auto *h = sq();
    if (!h->deserialize || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zSchema)) return SQLITE_MISUSE_;
    if (szDb < 0 || szBuf < 0) return SQLITE_MISUSE_;
    if (pData && szDb > 0 && szDb <= (1ll << 30) && !probe_in_ptr(pData, static_cast<size_t>(szDb))) return SQLITE_MISUSE_;
    if ((mFlags & 1u /* SQLITE_DESERIALIZE_FREEONCLOSE */) && pData && !sq_unreg(pData, SQ_KIND_ALLOC)) return SQLITE_MISUSE_;
    return h->deserialize(db, zSchema, pData, szDb, szBuf, mFlags);
}
static WINAPI int tt_sqlite3_drop_modules(sqlite3 *db, const char **azKeep)
{
    auto *h = sq();
    if (!h->drop_modules || !sq_valid(db, SQ_KIND_DB)) return SQLITE_MISUSE_;
    if (azKeep) {
        for (size_t i = 0; i < 4096; ++i) {
            if (!probe_in_ptr(azKeep + i, sizeof(const char *))) return SQLITE_MISUSE_;
            if (!azKeep[i]) break;
            if (!probe_cstr_opt(azKeep[i])) return SQLITE_MISUSE_;
        }
    }
    return h->drop_modules(db, azKeep);
}
static WINAPI int tt_sqlite3_enable_load_extension(sqlite3 *db, int onoff) { auto *h = sq(); return (h->enable_load_extension && sq_valid(db, SQ_KIND_DB)) ? h->enable_load_extension(db, onoff) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_enable_shared_cache(int onoff) { auto *h = sq(); return h->enable_shared_cache ? h->enable_shared_cache(onoff) : SQLITE_ERROR_; }
static WINAPI int tt_sqlite3_errcode(sqlite3 *db) { auto *h = sq(); if (db && !sq_valid(db, SQ_KIND_DB)) return SQLITE_MISUSE_; return h->errcode ? h->errcode(db) : SQLITE_NOMEM_; }
static WINAPI const char *tt_sqlite3_errmsg(sqlite3 *db) { auto *h = sq(); if (db && !sq_valid(db, SQ_KIND_DB)) return sq_guest_cstr(h->errstr ? h->errstr(SQLITE_MISUSE_) : "bad parameter or other API misuse"); return sq_guest_cstr(h->errmsg ? h->errmsg(db) : "libsqlite3 unavailable"); }
static WINAPI const void *tt_sqlite3_errmsg16(sqlite3 *db) { auto *h = sq(); if (db && !sq_valid(db, SQ_KIND_DB)) return sq_guest_wstr(u"bad parameter or other API misuse"); return sq_guest_wstr(h->errmsg16 ? h->errmsg16(db) : u"libsqlite3 unavailable"); }
static WINAPI int tt_sqlite3_error_offset(sqlite3 *db) { auto *h = sq(); if (db && !sq_valid(db, SQ_KIND_DB)) return -1; return h->error_offset ? h->error_offset(db) : -1; }
static WINAPI const char *tt_sqlite3_errstr(int rc) { auto *h = sq(); return sq_guest_cstr(h->errstr ? h->errstr(rc) : "error"); }

static WINAPI int tt_sqlite3_exec(sqlite3 *db, const char *sql, GuestExecCb cb, void *arg, char **errmsg)
{
    auto *h = sq();
    if (!h->exec || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(sql) || !probe_out_ptr(errmsg, sizeof(char *)) || !cb_fn_ok(cb)) return SQLITE_MISUSE_;
    char *local_err = nullptr;
    int r;
    if (!cb) r = h->exec(db, sql, nullptr, nullptr, errmsg ? &local_err : nullptr);
    else { ExecCtx ctx{ cb, arg }; r = h->exec(db, sql, sysv_exec_tramp, &ctx, errmsg ? &local_err : nullptr); }
    if (errmsg) {
        if (!tt_poke_copy(errmsg, &local_err, sizeof(local_err))) {
            if (local_err && h->free_fn) h->free_fn(local_err);
            return SQLITE_MISUSE_;
        }
        if (local_err) sq_reg(local_err, SQ_KIND_ALLOC);
    }
    return r;
}

static WINAPI char *tt_sqlite3_expanded_sql(sqlite3_stmt *s)
{
    auto *h = sq();
    char *p = (h->expanded_sql && sq_valid(s, SQ_KIND_STMT)) ? h->expanded_sql(s) : nullptr;
    if (p) sq_reg(p, SQ_KIND_ALLOC);
    return p;
}
static WINAPI int tt_sqlite3_expired(sqlite3_stmt *s) { auto *h = sq(); if (!s) return 1; return (h->expired && sq_valid(s, SQ_KIND_STMT)) ? h->expired(s) : 0; }
static WINAPI int tt_sqlite3_extended_errcode(sqlite3 *db) { auto *h = sq(); if (db && !sq_valid(db, SQ_KIND_DB)) return SQLITE_MISUSE_; return h->extended_errcode ? h->extended_errcode(db) : SQLITE_NOMEM_; }
static WINAPI int tt_sqlite3_extended_result_codes(sqlite3 *db, int onoff) { auto *h = sq(); return (h->extended_result_codes && sq_valid(db, SQ_KIND_DB)) ? h->extended_result_codes(db, onoff) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_file_control(sqlite3 *db, const char *zDbName, int op, void *pArg)
{
    auto *h = sq();
    if (!h->file_control || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zDbName)) return SQLITE_MISUSE_;
    return h->file_control(db, zDbName, op, pArg);
}
static WINAPI const char *tt_sqlite3_filename_database(sqlite3_filename f) { auto *h = sq(); return h->filename_database ? sq_guest_cstr(h->filename_database(f)) : nullptr; }
static WINAPI const char *tt_sqlite3_filename_journal(sqlite3_filename f) { auto *h = sq(); return h->filename_journal ? sq_guest_cstr(h->filename_journal(f)) : nullptr; }
static WINAPI const char *tt_sqlite3_filename_wal(sqlite3_filename f) { auto *h = sq(); return h->filename_wal ? sq_guest_cstr(h->filename_wal(f)) : nullptr; }
static WINAPI int tt_sqlite3_finalize(sqlite3_stmt *s)
{
    auto *h = sq();
    if (!s) return SQLITE_OK_;
    if (!h->finalize || !sq_unreg(s, SQ_KIND_STMT)) return SQLITE_MISUSE_;
    return h->finalize(s);
}
static WINAPI void tt_sqlite3_free(void *p)
{
    if (!p) return;
    if (!sq_unreg(p, SQ_KIND_ALLOC)) return;
    auto *h = sq();
    if (h->free_fn) h->free_fn(p); else tt_heap_free(p);
}
static WINAPI void tt_sqlite3_free_filename(sqlite3_filename f) { auto *h = sq(); if (h->free_filename && sq_unreg(f, SQ_KIND_FNAME)) h->free_filename(f); }
static WINAPI void tt_sqlite3_free_table(char **res) { auto *h = sq(); if (h->free_table && res && sq_unreg(res, SQ_KIND_TABLE)) h->free_table(res); }
static WINAPI int tt_sqlite3_get_autocommit(sqlite3 *db) { auto *h = sq(); return (h->get_autocommit && sq_valid(db, SQ_KIND_DB)) ? h->get_autocommit(db) : 0; }
static WINAPI void *tt_sqlite3_get_auxdata(sqlite3_context *ctx, int n) { auto *h = sq(); return (h->get_auxdata && ctx) ? h->get_auxdata(ctx, n) : nullptr; }
static WINAPI void *tt_sqlite3_get_clientdata(sqlite3 *db, const char *zName)
{
    auto *h = sq();
    if (!h->get_clientdata || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zName)) return nullptr;
    return h->get_clientdata(db, zName);
}
static WINAPI int tt_sqlite3_get_table(sqlite3 *db, const char *zSql, char ***pazResult, int *pnRow, int *pnCol, char **pzErr)
{
    auto *h = sq();
    if (!h->get_table || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zSql) || !probe_out_ptr(pazResult, sizeof(*pazResult)) ||
        !probe_out_ptr(pnRow, sizeof(int)) || !probe_out_ptr(pnCol, sizeof(int)) || !probe_out_ptr(pzErr, sizeof(char *))) {
        return SQLITE_MISUSE_;
    }
    int r = h->get_table(db, zSql, pazResult, pnRow, pnCol, pzErr);
    if (pazResult && *pazResult) sq_reg(*pazResult, SQ_KIND_TABLE);
    if (pzErr && *pzErr) sq_reg(*pzErr, SQ_KIND_ALLOC);
    return r;
}
static WINAPI int tt_sqlite3_global_recover(void) { auto *h = sq(); return h->global_recover ? h->global_recover() : SQLITE_OK_; }
static WINAPI sqlite3_int64 tt_sqlite3_hard_heap_limit64(sqlite3_int64 n) { auto *h = sq(); return h->hard_heap_limit64 ? h->hard_heap_limit64(n) : 0; }
static WINAPI int tt_sqlite3_initialize(void) { auto *h = sq(); return h->initialize ? h->initialize() : SQLITE_ERROR_; }
static WINAPI void tt_sqlite3_interrupt(sqlite3 *db) { auto *h = sq(); if (h->interrupt && sq_valid(db, SQ_KIND_DB)) h->interrupt(db); }
static WINAPI int tt_sqlite3_is_interrupted(sqlite3 *db) { auto *h = sq(); return (h->is_interrupted && sq_valid(db, SQ_KIND_DB)) ? h->is_interrupted(db) : 0; }
static WINAPI int tt_sqlite3_keyword_check(const char *z, int n)
{
    auto *h = sq();
    if (!h->keyword_check || (n > 0 && !probe_in_ptr(z, static_cast<size_t>(n)))) return 0;
    return h->keyword_check(z, n);
}
static WINAPI int tt_sqlite3_keyword_count(void) { auto *h = sq(); return h->keyword_count ? h->keyword_count() : 0; }
static WINAPI int tt_sqlite3_keyword_name(int i, const char **pzName, int *pnName)
{
    auto *h = sq();
    if (!h->keyword_name || !probe_out_ptr(pzName, sizeof(*pzName)) || !probe_out_ptr(pnName, sizeof(int))) return SQLITE_ERROR_;
    const char *name = nullptr;
    int len = 0;
    int r = h->keyword_name(i, &name, &len);
    if (r == SQLITE_OK_) {
        const char *gname = (name && len > 0) ? sq_guest_cstr_n(name, static_cast<size_t>(len)) : sq_guest_cstr(name);
        if (name && !gname) return SQLITE_NOMEM_;
        if (pzName && !tt_poke_copy(pzName, &gname, sizeof(gname))) return SQLITE_ERROR_;
        if (pnName && !tt_poke_copy(pnName, &len, sizeof(len))) return SQLITE_ERROR_;
    }
    return r;
}
static WINAPI sqlite3_int64 tt_sqlite3_last_insert_rowid(sqlite3 *db) { auto *h = sq(); return (h->last_insert_rowid && sq_valid(db, SQ_KIND_DB)) ? h->last_insert_rowid(db) : 0; }
#ifdef __x86_64__
static WINAPI const char *tt_sqlite3_libversion(void) { auto *h = sq(); return sq_guest_cstr(h->libversion ? h->libversion() : g_sqlite3_version); }
#else
static WINAPI const char *tt_sqlite3_libversion(void)
{
    auto *h = sq();
    const char *v = h->libversion ? h->libversion() : nullptr;
    if (v) return sq_guest_cstr(v);
    Sqlite3LowData *d = sqlite3_low_data();
    return d ? d->version : nullptr;
}
#endif
static WINAPI int tt_sqlite3_libversion_number(void) { auto *h = sq(); return h->libversion_number ? h->libversion_number() : 3045000; }
static WINAPI int tt_sqlite3_limit(sqlite3 *db, int id, int newVal) { auto *h = sq(); return (h->limit && sq_valid(db, SQ_KIND_DB)) ? h->limit(db, id, newVal) : -1; }
static WINAPI int tt_sqlite3_load_extension(sqlite3 *db, const char *zFile, const char *zProc, char **pzErr)
{
    auto *h = sq();
    if (!h->load_extension || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zFile) || !probe_cstr_opt(zProc) || !probe_out_ptr(pzErr, sizeof(char *))) return SQLITE_ERROR_;
    std::string unix_file = zFile ? translate_sqlite_path_utf8(zFile) : std::string();
    int r = h->load_extension(db, zFile ? unix_file.c_str() : nullptr, zProc, pzErr);
    if (pzErr && *pzErr) sq_reg(*pzErr, SQ_KIND_ALLOC);
    return r;
}

static CDECL void tt_sqlite3_log(int iErrCode, const char *zFormat, ...)
{
    auto *h = sq();
    if (!h->log || !zFormat) return;
    tt_va_list ap;
    tt_va_start(ap, zFormat);
    tt::TryBuf msg;
    bool ok = format_sqlite_va(zFormat, reinterpret_cast<void *>(ap), msg);
    tt_va_end(ap);
    if (ok && msg.append("", 1)) h->log(iErrCode, "%s", msg.data());
}

static WINAPI void *tt_sqlite3_malloc(int n)
{
    if (n <= 0) return nullptr;
    auto *h = sq();
    void *p = h->malloc_fn ? h->malloc_fn(n) : nullptr;
    if (p) sq_reg(p, SQ_KIND_ALLOC);
    return p;
}
static WINAPI void *tt_sqlite3_malloc64(sqlite3_uint64 n)
{
    if (n == 0) return nullptr;
    auto *h = sq();
    void *p = h->malloc64 ? h->malloc64(n) : nullptr;
    if (p) sq_reg(p, SQ_KIND_ALLOC);
    return p;
}

static WINAPI int tt_sqlite3_memory_alarm(GuestMemAlarmCb cb, void *arg, sqlite3_int64 threshold)
{
    auto *h = sq();
    if (!h->memory_alarm) return SQLITE_ERROR_;
    if (!cb_fn_ok(cb)) return SQLITE_MISUSE_;
    {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        g_mem_alarm_cb = cb;
        g_mem_alarm_arg = arg;
    }
    return h->memory_alarm(cb ? sysv_mem_alarm_tramp : nullptr, nullptr, threshold);
}

static WINAPI sqlite3_int64 tt_sqlite3_memory_highwater(int resetFlag) { auto *h = sq(); return h->memory_highwater ? h->memory_highwater(resetFlag) : 0; }
static WINAPI sqlite3_int64 tt_sqlite3_memory_used(void) { auto *h = sq(); return h->memory_used ? h->memory_used() : 0; }

static CDECL char *tt_sqlite3_mprintf(const char *zFormat, ...)
{
    if (!zFormat || !probe_cstr_opt(zFormat)) return nullptr;
    tt_va_list ap;
    tt_va_start(ap, zFormat);
    tt::TryBuf out;
    bool ok = format_sqlite_va(zFormat, reinterpret_cast<void *>(ap), out);
    tt_va_end(ap);
    return ok ? alloc_sqlite_str(out) : nullptr;
}

static WINAPI sqlite3_uint64 tt_sqlite3_msize(void *p) { auto *h = sq(); return (h->msize && sq_valid(p, SQ_KIND_ALLOC)) ? h->msize(p) : 0; }
static WINAPI sqlite3_mutex *tt_sqlite3_mutex_alloc(int id)
{
    /* Guard valid SQLITE_MUTEX_* range (0..13) so host libsqlite3 never does an OOB static array read */
    if (id < 0 || id > 13) return nullptr;
    auto *h = sq();
    sqlite3_mutex *m = h->mutex_alloc ? h->mutex_alloc(id) : nullptr;
    if (m) sq_reg(m, (id == 0 || id == 1) ? SQ_KIND_MUTEX : SQ_KIND_MUTEX_STATIC);
    return m;
}
static WINAPI void tt_sqlite3_mutex_enter(sqlite3_mutex *m) { auto *h = sq(); if (h->mutex_enter && sq_mutex_valid(m)) h->mutex_enter(m); }
static WINAPI void tt_sqlite3_mutex_free(sqlite3_mutex *m) { auto *h = sq(); if (h->mutex_free && sq_unreg(m, SQ_KIND_MUTEX)) h->mutex_free(m); }
static WINAPI void tt_sqlite3_mutex_leave(sqlite3_mutex *m) { auto *h = sq(); if (h->mutex_leave && sq_mutex_valid(m)) h->mutex_leave(m); }
static WINAPI int tt_sqlite3_mutex_try(sqlite3_mutex *m) { auto *h = sq(); return (h->mutex_try && sq_mutex_valid(m)) ? h->mutex_try(m) : SQLITE_OK_; }
static WINAPI sqlite3_stmt *tt_sqlite3_next_stmt(sqlite3 *db, sqlite3_stmt *s)
{
    auto *h = sq();
    if (!h->next_stmt || !sq_valid(db, SQ_KIND_DB) || (s && !sq_valid(s, SQ_KIND_STMT))) return nullptr;
    sqlite3_stmt *r = h->next_stmt(db, s);
    if (r) sq_reg(r, SQ_KIND_STMT);
    return r;
}

static WINAPI int tt_sqlite3_open(const char *filename, sqlite3 **ppDb)
{
    auto *h = sq();
    if (!ppDb || !probe_out_ptr(ppDb, sizeof(*ppDb))) return SQLITE_MISUSE_;
    *ppDb = nullptr;
    if (!h->open) return SQLITE_ERROR_;
    if (filename && !probe_cstr_opt(filename)) return SQLITE_MISUSE_;
    std::string path = filename ? translate_sqlite_path_utf8(filename) : std::string();
    AutoExtOpenGuard open_guard;
    int r = h->open(filename ? path.c_str() : nullptr, ppDb);
    if (*ppDb) sq_reg(*ppDb, SQ_KIND_DB);
    return r;
}

static WINAPI int tt_sqlite3_open16(const void *filename, sqlite3 **ppDb)
{
    auto *h = sq();
    if (!ppDb || !probe_out_ptr(ppDb, sizeof(*ppDb))) return SQLITE_MISUSE_;
    *ppDb = nullptr;
    if (!h->open16) return SQLITE_ERROR_;
    if (filename && !probe_wstr_opt(filename)) return SQLITE_MISUSE_;
    if (!filename) {
        AutoExtOpenGuard open_guard;
        int r = h->open16(nullptr, ppDb);
        if (*ppDb) sq_reg(*ppDb, SQ_KIND_DB);
        return r;
    }
    tt::U8 u8(static_cast<const WCHAR *>(filename));
    if (!u8.c_str()) return SQLITE_NOMEM_;
    std::string unix_path = translate_sqlite_path_utf8(u8.c_str());
    tt::U16 w16(unix_path.c_str());
    if (!w16.c_str()) return SQLITE_NOMEM_;
    AutoExtOpenGuard open_guard;
    int r = h->open16(w16.c_str(), ppDb);
    if (*ppDb) sq_reg(*ppDb, SQ_KIND_DB);
    return r;
}

static WINAPI int tt_sqlite3_open_v2(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs)
{
    auto *h = sq();
    if (!ppDb || !probe_out_ptr(ppDb, sizeof(*ppDb))) return SQLITE_MISUSE_;
    *ppDb = nullptr;
    if (!h->open_v2) return SQLITE_ERROR_;
    if ((filename && !probe_cstr_opt(filename)) || !probe_cstr_opt(zVfs)) return SQLITE_MISUSE_;
    std::string path = filename ? translate_sqlite_path_utf8(filename) : std::string();
    /* Translate Windows default VFS names to default host VFS */
    const char *vfs = zVfs;
    if (vfs && (strcmp(vfs, "win32") == 0 || strcmp(vfs, "win32-longpath") == 0)) vfs = nullptr;
    AutoExtOpenGuard open_guard;
    int r = h->open_v2(filename ? path.c_str() : nullptr, ppDb, flags, vfs);
    if (*ppDb) sq_reg(*ppDb, SQ_KIND_DB);
    return r;
}

static WINAPI int tt_sqlite3_os_end(void) { auto *h = sq(); return h->os_end ? h->os_end() : SQLITE_OK_; }
static WINAPI int tt_sqlite3_os_init(void) { auto *h = sq(); return h->os_init ? h->os_init() : SQLITE_OK_; }
static WINAPI int tt_sqlite3_overload_function(sqlite3 *db, const char *zFuncName, int nArg)
{
    auto *h = sq();
    if (!h->overload_function || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zFuncName)) return SQLITE_MISUSE_;
    return h->overload_function(db, zFuncName, nArg);
}

static WINAPI int tt_sqlite3_prepare(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail)
{
    auto *h = sq();
    if (!h->prepare || !sq_valid(db, SQ_KIND_DB) || !ppStmt || !probe_out_ptr(ppStmt, sizeof(*ppStmt)) || !probe_out_ptr(pzTail, sizeof(*pzTail))) return SQLITE_MISUSE_;
    if (zSql && !probe_cstr_n(zSql, nByte)) return SQLITE_MISUSE_;
    int r = h->prepare(db, zSql, nByte, ppStmt, pzTail);
    if (r == SQLITE_OK_ && *ppStmt) sq_reg(*ppStmt, SQ_KIND_STMT);
    return r;
}
static WINAPI int tt_sqlite3_prepare16(sqlite3 *db, const void *zSql, int nByte, sqlite3_stmt **ppStmt, const void **pzTail)
{
    auto *h = sq();
    if (!h->prepare16 || !sq_valid(db, SQ_KIND_DB) || !ppStmt || !probe_out_ptr(ppStmt, sizeof(*ppStmt)) || !probe_out_ptr(pzTail, sizeof(*pzTail))) return SQLITE_MISUSE_;
    if (zSql && !probe_wstr_n(zSql, nByte)) return SQLITE_MISUSE_;
    int r = h->prepare16(db, zSql, nByte, ppStmt, pzTail);
    if (r == SQLITE_OK_ && *ppStmt) sq_reg(*ppStmt, SQ_KIND_STMT);
    return r;
}
static WINAPI int tt_sqlite3_prepare16_v2(sqlite3 *db, const void *zSql, int nByte, sqlite3_stmt **ppStmt, const void **pzTail)
{
    auto *h = sq();
    if (!h->prepare16_v2 || !sq_valid(db, SQ_KIND_DB) || !ppStmt || !probe_out_ptr(ppStmt, sizeof(*ppStmt)) || !probe_out_ptr(pzTail, sizeof(*pzTail))) return SQLITE_MISUSE_;
    if (zSql && !probe_wstr_n(zSql, nByte)) return SQLITE_MISUSE_;
    int r = h->prepare16_v2(db, zSql, nByte, ppStmt, pzTail);
    if (r == SQLITE_OK_ && *ppStmt) sq_reg(*ppStmt, SQ_KIND_STMT);
    return r;
}
static WINAPI int tt_sqlite3_prepare16_v3(sqlite3 *db, const void *zSql, int nByte, unsigned int prepFlags, sqlite3_stmt **ppStmt, const void **pzTail)
{
    auto *h = sq();
    if (!h->prepare16_v3 || !sq_valid(db, SQ_KIND_DB) || !ppStmt || !probe_out_ptr(ppStmt, sizeof(*ppStmt)) || !probe_out_ptr(pzTail, sizeof(*pzTail))) return SQLITE_MISUSE_;
    if (zSql && !probe_wstr_n(zSql, nByte)) return SQLITE_MISUSE_;
    int r = h->prepare16_v3(db, zSql, nByte, prepFlags, ppStmt, pzTail);
    if (r == SQLITE_OK_ && *ppStmt) sq_reg(*ppStmt, SQ_KIND_STMT);
    return r;
}
static WINAPI int tt_sqlite3_prepare_v2(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail)
{
    auto *h = sq();
    if (!h->prepare_v2 || !sq_valid(db, SQ_KIND_DB) || !ppStmt || !probe_out_ptr(ppStmt, sizeof(*ppStmt)) || !probe_out_ptr(pzTail, sizeof(*pzTail))) return SQLITE_MISUSE_;
    if (zSql && !probe_cstr_n(zSql, nByte)) return SQLITE_MISUSE_;
    int r = h->prepare_v2(db, zSql, nByte, ppStmt, pzTail);
    if (r == SQLITE_OK_ && *ppStmt) sq_reg(*ppStmt, SQ_KIND_STMT);
    return r;
}
static WINAPI int tt_sqlite3_prepare_v3(sqlite3 *db, const char *zSql, int nByte, unsigned int prepFlags, sqlite3_stmt **ppStmt, const char **pzTail)
{
    auto *h = sq();
    if (!h->prepare_v3 || !sq_valid(db, SQ_KIND_DB) || !ppStmt || !probe_out_ptr(ppStmt, sizeof(*ppStmt)) || !probe_out_ptr(pzTail, sizeof(*pzTail))) return SQLITE_MISUSE_;
    if (zSql && !probe_cstr_n(zSql, nByte)) return SQLITE_MISUSE_;
    int r = h->prepare_v3(db, zSql, nByte, prepFlags, ppStmt, pzTail);
    if (r == SQLITE_OK_ && *ppStmt) sq_reg(*ppStmt, SQ_KIND_STMT);
    return r;
}

static WINAPI void *tt_sqlite3_profile(sqlite3 *db, GuestProfileCb cb, void *arg)
{
    auto *h = sq();
    if (!h->profile || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return nullptr;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return nullptr;
    void *prev = nullptr;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        prev = hk->profile_arg;
        hk->profile_cb = cb;
        hk->profile_arg = arg;
    }
    h->profile(db, cb ? sysv_profile_tramp : nullptr, cb ? db : nullptr);
    return prev;
}

static WINAPI void tt_sqlite3_progress_handler(sqlite3 *db, int nOps, GuestProgressCb cb, void *arg)
{
    auto *h = sq();
    if (!h->progress_handler || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        hk->progress_cb = cb;
        hk->progress_arg = arg;
    }
    h->progress_handler(db, nOps, cb ? sysv_progress_tramp : nullptr, cb ? db : nullptr);
}

static WINAPI void tt_sqlite3_randomness(int n, void *pBuf)
{
    auto *h = sq();
    if (!h->randomness || n <= 0 || !pBuf || !probe_out_ptr(pBuf, static_cast<size_t>(n))) return;
    h->randomness(n, pBuf);
}

static WINAPI void *tt_sqlite3_realloc(void *p, int n)
{
    auto *h = sq();
    if (!h->realloc_fn) return nullptr;
    if (n <= 0) {
        if (p && sq_unreg(p, SQ_KIND_ALLOC)) h->realloc_fn(p, 0);
        return nullptr;
    }
    if (p && !sq_unreg(p, SQ_KIND_ALLOC)) return nullptr;
    void *r = h->realloc_fn(p, n);
    if (r) sq_reg(r, SQ_KIND_ALLOC);
    else if (p) sq_reg(p, SQ_KIND_ALLOC);
    return r;
}
static WINAPI void *tt_sqlite3_realloc64(void *p, sqlite3_uint64 n)
{
    auto *h = sq();
    if (!h->realloc64) return nullptr;
    if (n == 0) {
        if (p && sq_unreg(p, SQ_KIND_ALLOC)) h->realloc64(p, 0);
        return nullptr;
    }
    if (p && !sq_unreg(p, SQ_KIND_ALLOC)) return nullptr;
    void *r = h->realloc64(p, n);
    if (r) sq_reg(r, SQ_KIND_ALLOC);
    else if (p) sq_reg(p, SQ_KIND_ALLOC);
    return r;
}
static WINAPI int tt_sqlite3_release_memory(int n) { auto *h = sq(); return h->release_memory ? h->release_memory(n) : 0; }
static WINAPI int tt_sqlite3_reset(sqlite3_stmt *s)
{
    auto *h = sq();
    if (!s) return SQLITE_OK_;
    return (h->reset && sq_valid(s, SQ_KIND_STMT)) ? h->reset(s) : SQLITE_MISUSE_;
}

static WINAPI void tt_sqlite3_reset_auto_extension(void)
{
    auto *h = sq();
    tt::SysvScopedLock op_lk(g_auto_ext_op_mutex);
    if (h->reset_auto_extension) h->reset_auto_extension();
    {
        tt::SysvScopedLock lk(g_global_cb_mutex);
        bool busy = __atomic_load_n(&g_auto_ext_open_inflight, __ATOMIC_SEQ_CST) != 0;
        size_t n = g_auto_ext_map.size();
        for (const auto &kv : g_auto_ext_map)
            g_auto_ext_pool.release(reinterpret_cast<void *>(kv.second), busy);
        g_auto_ext_map.clear();
        if (!busy) g_auto_ext_pool.drain_retired();
        if (n) __atomic_sub_fetch(&g_tramp_live, n, __ATOMIC_RELAXED);
    }
}

static WINAPI void tt_sqlite3_result_blob(sqlite3_context *ctx, const void *val, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->result_blob || !ctx) return;
    if (val && n > 0 && !probe_in_ptr(val, static_cast<size_t>(n))) return;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_blob(ctx, val, n, hd);
}
static WINAPI void tt_sqlite3_result_blob64(sqlite3_context *ctx, const void *val, sqlite3_uint64 n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->result_blob64 || !ctx) return;
    if (val && n > 0 && n <= (1ull << 30) && !probe_in_ptr(val, static_cast<size_t>(n))) return;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_blob64(ctx, val, n, hd);
}
static WINAPI void tt_sqlite3_result_double(sqlite3_context *ctx, double v) { auto *h = sq(); if (h->result_double && ctx) h->result_double(ctx, v); }
static WINAPI void tt_sqlite3_result_error(sqlite3_context *ctx, const char *s, int n)
{
    auto *h = sq();
    if (!h->result_error || !ctx) return;
    if (s && !probe_cstr_n(s, n)) return;
    h->result_error(ctx, s, n);
}
static WINAPI void tt_sqlite3_result_error16(sqlite3_context *ctx, const void *s, int n)
{
    auto *h = sq();
    if (!h->result_error16 || !ctx) return;
    if (s && !probe_wstr_n(s, n)) return;
    h->result_error16(ctx, s, n);
}
static WINAPI void tt_sqlite3_result_error_code(sqlite3_context *ctx, int code) { auto *h = sq(); if (h->result_error_code && ctx) h->result_error_code(ctx, code); }
static WINAPI void tt_sqlite3_result_error_nomem(sqlite3_context *ctx) { auto *h = sq(); if (h->result_error_nomem && ctx) h->result_error_nomem(ctx); }
static WINAPI void tt_sqlite3_result_error_toobig(sqlite3_context *ctx) { auto *h = sq(); if (h->result_error_toobig && ctx) h->result_error_toobig(ctx); }
static WINAPI void tt_sqlite3_result_int(sqlite3_context *ctx, int v) { auto *h = sq(); if (h->result_int && ctx) h->result_int(ctx, v); }
static WINAPI void tt_sqlite3_result_int64(sqlite3_context *ctx, sqlite3_int64 v) { auto *h = sq(); if (h->result_int64 && ctx) h->result_int64(ctx, v); }
static WINAPI void tt_sqlite3_result_null(sqlite3_context *ctx) { auto *h = sq(); if (h->result_null && ctx) h->result_null(ctx); }
static WINAPI void tt_sqlite3_result_pointer(sqlite3_context *ctx, void *p, const char *type, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->result_pointer || !ctx || !probe_cstr_opt(type)) return;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_pointer(ctx, p, type, hd);
}
static WINAPI void tt_sqlite3_result_subtype(sqlite3_context *ctx, unsigned int st) { auto *h = sq(); if (h->result_subtype && ctx) h->result_subtype(ctx, st); }
static WINAPI void tt_sqlite3_result_text(sqlite3_context *ctx, const char *s, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->result_text || !ctx) return;
    if (s && !probe_cstr_n(s, n)) return;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_text(ctx, s, n, hd);
}
static WINAPI void tt_sqlite3_result_text16(sqlite3_context *ctx, const void *s, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->result_text16 || !ctx) return;
    if (s && !probe_wstr_n(s, n)) return;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_text16(ctx, s, n, hd);
}
static WINAPI void tt_sqlite3_result_text16be(sqlite3_context *ctx, const void *s, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->result_text16be || !ctx) return;
    if (s && !probe_wstr_n(s, n)) return;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_text16be(ctx, s, n, hd);
}
static WINAPI void tt_sqlite3_result_text16le(sqlite3_context *ctx, const void *s, int n, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->result_text16le || !ctx) return;
    if (s && !probe_wstr_n(s, n)) return;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_text16le(ctx, s, n, hd);
}
static WINAPI void tt_sqlite3_result_text64(sqlite3_context *ctx, const char *s, sqlite3_uint64 n, GuestDestructor xDel, unsigned char enc)
{
    auto *h = sq();
    if (!h->result_text64 || !ctx) return;
    if (s && n > 0 && n <= (1ull << 30)) {
        size_t len = 0;
        if (!tt_safe_strnlen(s, 1, static_cast<size_t>(n), &len)) return;
    }
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) {
        if (dr == SQLITE_NOMEM_ && h->result_error_nomem) h->result_error_nomem(ctx);
        else if (h->result_error_code) h->result_error_code(ctx, dr);
        return;
    }
    h->result_text64(ctx, s, n, hd, enc);
}
static WINAPI void tt_sqlite3_result_value(sqlite3_context *ctx, sqlite3_value *v) { auto *h = sq(); if (h->result_value && ctx) h->result_value(ctx, v); }
static WINAPI void tt_sqlite3_result_zeroblob(sqlite3_context *ctx, int n) { auto *h = sq(); if (h->result_zeroblob && ctx) h->result_zeroblob(ctx, n); }
static WINAPI int tt_sqlite3_result_zeroblob64(sqlite3_context *ctx, sqlite3_uint64 n) { auto *h = sq(); return (h->result_zeroblob64 && ctx) ? h->result_zeroblob64(ctx, n) : SQLITE_MISUSE_; }

static WINAPI void *tt_sqlite3_rollback_hook(sqlite3 *db, GuestRollbackCb cb, void *arg)
{
    auto *h = sq();
    if (!h->rollback_hook || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return nullptr;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return nullptr;
    void *prev = nullptr;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        prev = hk->rollback_arg;
        hk->rollback_cb = cb;
        hk->rollback_arg = arg;
    }
    h->rollback_hook(db, cb ? sysv_rollback_tramp : nullptr, cb ? db : nullptr);
    return prev;
}

static WINAPI int tt_sqlite3_rtree_geometry_callback(sqlite3 *db, const char *zGeom, GuestRtreeGeomCb xGeom, void *pContext)
{
    auto *h = sq();
    if (!h->rtree_geometry_callback || !sq_valid(db, SQ_KIND_DB) || !zGeom || !probe_cstr_opt(zGeom) || !cb_fn_ok(xGeom)) return SQLITE_MISUSE_;
    if (!xGeom) return h->rtree_geometry_callback(db, zGeom, nullptr, nullptr);
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return SQLITE_NOMEM_;
    std::unique_ptr<RtreeGeomCtx> rc(new (std::nothrow) RtreeGeomCtx{ xGeom, pContext });
    if (!rc) return SQLITE_NOMEM_;
    RtreeGeomCtx *raw = rc.get();
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        if (!tt::try_vec_grow(hk->rtree_geoms, hk->rtree_geoms.size() + 1u))
            return SQLITE_NOMEM_;
    }
    int r = h->rtree_geometry_callback(db, zGeom, sysv_rtree_geom_tramp, raw);
    if (r == SQLITE_OK_) {
        bool stored = false;
        {
            tt::SysvScopedWrLock lk(hook_shard(db).lock);
            if (tt::try_vec_grow(hk->rtree_geoms, hk->rtree_geoms.size() + 1u)) {
                hk->rtree_geoms.push_back(std::move(rc));
                stored = true;
            }
        }
        if (!stored) {
            h->rtree_geometry_callback(db, zGeom, nullptr, nullptr);
            return SQLITE_NOMEM_;
        }
    }
    return r;
}

static WINAPI int tt_sqlite3_rtree_query_callback(sqlite3 *db, const char *zQuery, GuestRtreeQueryCb xQuery, void *pContext, GuestDestructor xDestructor)
{
    auto *h = sq();
    if (!h->rtree_query_callback || !sq_valid(db, SQ_KIND_DB) || !zQuery || !probe_cstr_opt(zQuery) || !cb_fn_ok(xQuery) || !cb_fn_ok(xDestructor)) return SQLITE_MISUSE_;
    if (!xQuery) return h->rtree_query_callback(db, zQuery, nullptr, nullptr, nullptr);
    SqRef<RtreeQueryFlag> ran(new (std::nothrow) RtreeQueryFlag());
    if (!ran) return SQLITE_NOMEM_;
    auto *rc = new (std::nothrow) RtreeQueryCtx{ xQuery, xDestructor, pContext, ran };
    if (!rc) return SQLITE_NOMEM_;
    int r = h->rtree_query_callback(db, zQuery, sysv_rtree_query_tramp, rc, sysv_rtree_query_dtor);
    if (r != SQLITE_OK_ && !ran->ran) delete rc;
    return r;
}

static WINAPI unsigned char *tt_sqlite3_serialize(sqlite3 *db, const char *zSchema, sqlite3_int64 *piSize, unsigned int mFlags)
{
    auto *h = sq();
    if (!h->serialize || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zSchema) || !probe_out_ptr(piSize, sizeof(sqlite3_int64))) return nullptr;
    unsigned char *p = h->serialize(db, zSchema, piSize, mFlags);
    if (p && !(mFlags & 1 /* SQLITE_SERIALIZE_NOCOPY */)) sq_reg(p, SQ_KIND_ALLOC);
    return p;
}

static WINAPI int tt_sqlite3_set_authorizer(sqlite3 *db, GuestAuthCb cb, void *arg)
{
    auto *h = sq();
    if (!h->set_authorizer || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return SQLITE_MISUSE_;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return SQLITE_NOMEM_;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        hk->auth_cb = cb;
        hk->auth_arg = arg;
    }
    return h->set_authorizer(db, cb ? sysv_auth_tramp : nullptr, cb ? db : nullptr);
}

static WINAPI void tt_sqlite3_set_auxdata(sqlite3_context *ctx, int n, void *pAux, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->set_auxdata || !ctx) return;
    HostDestructor hd = nullptr;
    if (resolve_destructor(xDel, hd) != SQLITE_OK_) return;
    h->set_auxdata(ctx, n, pAux, hd);
}

static WINAPI int tt_sqlite3_set_clientdata(sqlite3 *db, const char *zName, void *pData, GuestDestructor xDel)
{
    auto *h = sq();
    if (!h->set_clientdata || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zName)) return SQLITE_MISUSE_;
    HostDestructor hd = nullptr;
    int dr = resolve_destructor(xDel, hd);
    if (dr != SQLITE_OK_) return dr;
    return h->set_clientdata(db, zName, pData, hd);
}

static WINAPI int tt_sqlite3_set_errmsg(sqlite3 *db, int errcode, const char *zErrMsg)
{
    auto *h = sq();
    if (!h->set_errmsg || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zErrMsg)) return SQLITE_MISUSE_;
    return h->set_errmsg(db, errcode, zErrMsg);
}

static WINAPI void tt_sqlite3_set_last_insert_rowid(sqlite3 *db, sqlite3_int64 id) { auto *h = sq(); if (h->set_last_insert_rowid && sq_valid(db, SQ_KIND_DB)) h->set_last_insert_rowid(db, id); }
static WINAPI int tt_sqlite3_setlk_timeout(sqlite3 *db, int ms, int flags) { auto *h = sq(); return (h->setlk_timeout && sq_valid(db, SQ_KIND_DB)) ? h->setlk_timeout(db, ms, flags) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_shutdown(void) { auto *h = sq(); return h->shutdown ? h->shutdown() : SQLITE_OK_; }
static WINAPI int tt_sqlite3_sleep(int ms) { auto *h = sq(); return h->sleep ? h->sleep(ms) : 0; }

static CDECL char *tt_sqlite3_snprintf(int n, char *zBuf, const char *zFormat, ...)
{
    if (n <= 0 || !zBuf) return zBuf;
    if (!probe_out_ptr(zBuf, static_cast<size_t>(n)) || !zFormat || !probe_cstr_opt(zFormat)) return zBuf;
    tt_va_list ap;
    tt_va_start(ap, zFormat);
    tt::TryBuf out;
    (void)format_sqlite_va(zFormat, reinterpret_cast<void *>(ap), out);
    tt_va_end(ap);
    size_t copy = std::min<size_t>(out.size(), static_cast<size_t>(n - 1));
    if (copy) memcpy(zBuf, out.data(), copy);
    zBuf[copy] = '\0';
    return zBuf;
}

static WINAPI void tt_sqlite3_soft_heap_limit(int n) { auto *h = sq(); if (h->soft_heap_limit) h->soft_heap_limit(n); }
static WINAPI sqlite3_int64 tt_sqlite3_soft_heap_limit64(sqlite3_int64 n) { auto *h = sq(); return h->soft_heap_limit64 ? h->soft_heap_limit64(n) : 0; }
static WINAPI const char *tt_sqlite3_sourceid(void) { auto *h = sq(); return sq_guest_cstr(h->sourceid ? h->sourceid() : ""); }
static WINAPI const char *tt_sqlite3_sql(sqlite3_stmt *s) { auto *h = sq(); return (h->sql && sq_valid(s, SQ_KIND_STMT)) ? sq_guest_cstr(h->sql(s)) : nullptr; }

static WINAPI int tt_sqlite3_status(int op, int *pCur, int *pHi, int reset)
{
    auto *h = sq();
    if (!h->status || !pCur || !pHi || op < 0 || op > 10 || !probe_out_ptr(pCur, sizeof(int)) || !probe_out_ptr(pHi, sizeof(int))) return SQLITE_MISUSE_;
    return h->status(op, pCur, pHi, reset);
}
static WINAPI int tt_sqlite3_status64(int op, sqlite3_int64 *pCur, sqlite3_int64 *pHi, int reset)
{
    auto *h = sq();
    if (!h->status64 || !pCur || !pHi || op < 0 || op > 10 || !probe_out_ptr(pCur, sizeof(sqlite3_int64)) || !probe_out_ptr(pHi, sizeof(sqlite3_int64))) return SQLITE_MISUSE_;
    return h->status64(op, pCur, pHi, reset);
}
static WINAPI int tt_sqlite3_step(sqlite3_stmt *s) { auto *h = sq(); return (h->step && sq_valid(s, SQ_KIND_STMT)) ? h->step(s) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_stmt_busy(sqlite3_stmt *s) { auto *h = sq(); return (h->stmt_busy && sq_valid(s, SQ_KIND_STMT)) ? h->stmt_busy(s) : 0; }
static WINAPI int tt_sqlite3_stmt_explain(sqlite3_stmt *s, int eMode) { auto *h = sq(); return (h->stmt_explain && sq_valid(s, SQ_KIND_STMT)) ? h->stmt_explain(s, eMode) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_stmt_isexplain(sqlite3_stmt *s) { auto *h = sq(); return (h->stmt_isexplain && sq_valid(s, SQ_KIND_STMT)) ? h->stmt_isexplain(s) : 0; }
static WINAPI int tt_sqlite3_stmt_readonly(sqlite3_stmt *s) { auto *h = sq(); if (!s) return 1; return (h->stmt_readonly && sq_valid(s, SQ_KIND_STMT)) ? h->stmt_readonly(s) : 0; }
static WINAPI int tt_sqlite3_stmt_status(sqlite3_stmt *s, int op, int reset) { auto *h = sq(); return (h->stmt_status && sq_valid(s, SQ_KIND_STMT)) ? h->stmt_status(s, op, reset) : 0; }

static WINAPI void tt_sqlite3_str_append(sqlite3_str *p, const char *zIn, int n)
{
    auto *h = sq();
    if (!h->str_append || !sq_valid(p, SQ_KIND_STR) || (zIn && n > 0 && !probe_in_ptr(zIn, static_cast<size_t>(n)))) return;
    h->str_append(p, zIn, n);
}
static WINAPI void tt_sqlite3_str_appendall(sqlite3_str *p, const char *zIn)
{
    auto *h = sq();
    if (!h->str_appendall || !sq_valid(p, SQ_KIND_STR) || !probe_cstr_opt(zIn)) return;
    h->str_appendall(p, zIn);
}
static WINAPI void tt_sqlite3_str_appendchar(sqlite3_str *p, int n, char c)
{
    auto *h = sq();
    if (h->str_appendchar && sq_valid(p, SQ_KIND_STR)) h->str_appendchar(p, n, c);
}
static CDECL void tt_sqlite3_str_appendf(sqlite3_str *p, const char *zFormat, ...)
{
    auto *h = sq();
    if (!h->str_append || !sq_valid(p, SQ_KIND_STR) || !zFormat || !probe_cstr_opt(zFormat)) return;
    tt_va_list ap;
    tt_va_start(ap, zFormat);
    tt::TryBuf out;
    bool ok = format_sqlite_va(zFormat, reinterpret_cast<void *>(ap), out);
    tt_va_end(ap);
    if (ok && out.size() <= (size_t)INT_MAX) h->str_append(p, out.data(), static_cast<int>(out.size()));
}
static WINAPI int tt_sqlite3_str_errcode(sqlite3_str *p) { auto *h = sq(); return (h->str_errcode && sq_valid(p, SQ_KIND_STR)) ? h->str_errcode(p) : SQLITE_NOMEM_; }
static WINAPI char *tt_sqlite3_str_finish(sqlite3_str *p)
{
    auto *h = sq();
    if (!h->str_finish || !sq_unreg(p, SQ_KIND_STR)) return nullptr;
    char *r = h->str_finish(p);
    if (r) sq_reg(r, SQ_KIND_ALLOC);
    return r;
}
static WINAPI int tt_sqlite3_str_length(sqlite3_str *p) { auto *h = sq(); return (h->str_length && sq_valid(p, SQ_KIND_STR)) ? h->str_length(p) : 0; }
static WINAPI sqlite3_str *tt_sqlite3_str_new(sqlite3 *db)
{
    auto *h = sq();
    if (!h->str_new || (db && !sq_valid(db, SQ_KIND_DB))) return nullptr;
    sqlite3_str *s = h->str_new(db);
    if (s) sq_reg(s, SQ_KIND_STR);
    return s;
}
static WINAPI void tt_sqlite3_str_reset(sqlite3_str *p) { auto *h = sq(); if (h->str_reset && sq_valid(p, SQ_KIND_STR)) h->str_reset(p); }
static WINAPI char *tt_sqlite3_str_value(sqlite3_str *p) { auto *h = sq(); return (h->str_value && sq_valid(p, SQ_KIND_STR)) ? h->str_value(p) : nullptr; }
static WINAPI void tt_sqlite3_str_vappendf(sqlite3_str *p, const char *zFormat, void *ap)
{
    auto *h = sq();
    if (!h->str_append || !sq_valid(p, SQ_KIND_STR) || !zFormat || !probe_cstr_opt(zFormat)) return;
    tt::TryBuf out;
    if (format_sqlite_va(zFormat, ap, out) && out.size() <= (size_t)INT_MAX)
        h->str_append(p, out.data(), static_cast<int>(out.size()));
}
static WINAPI int tt_sqlite3_strglob(const char *zGlob, const char *zStr)
{
    auto *h = sq();
    if (!h->strglob || !probe_cstr_opt(zGlob) || !probe_cstr_opt(zStr)) return -1;
    return h->strglob(zGlob, zStr);
}
static WINAPI int tt_sqlite3_stricmp(const char *a, const char *b)
{
    auto *h = sq();
    if (!h->stricmp || !probe_cstr_opt(a) || !probe_cstr_opt(b)) return 0;
    return h->stricmp(a, b);
}
static WINAPI int tt_sqlite3_strlike(const char *zGlob, const char *zStr, unsigned int cEsc)
{
    auto *h = sq();
    if (!h->strlike || !probe_cstr_opt(zGlob) || !probe_cstr_opt(zStr)) return -1;
    return h->strlike(zGlob, zStr, cEsc);
}
static WINAPI int tt_sqlite3_strnicmp(const char *a, const char *b, int n)
{
    auto *h = sq();
    if (!h->strnicmp || !probe_cstr_n(a, n) || !probe_cstr_n(b, n)) return 0;
    return h->strnicmp(a, b, n);
}
static WINAPI int tt_sqlite3_system_errno(sqlite3 *db) { auto *h = sq(); return (h->system_errno && sq_valid(db, SQ_KIND_DB)) ? h->system_errno(db) : 0; }

static WINAPI int tt_sqlite3_table_column_metadata(
    sqlite3 *db, const char *zDbName, const char *zTableName, const char *zColName,
    const char **pzDataType, const char **pzCollSeq, int *pNotNull, int *pPrimaryKey, int *pAutoinc)
{
    auto *h = sq();
    if (!h->table_column_metadata || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zDbName) || !probe_cstr_opt(zTableName) || !probe_cstr_opt(zColName)) return SQLITE_MISUSE_;
    if (!probe_out_ptr(pzDataType, sizeof(*pzDataType)) || !probe_out_ptr(pzCollSeq, sizeof(*pzCollSeq)) ||
        !probe_out_ptr(pNotNull, sizeof(int)) || !probe_out_ptr(pPrimaryKey, sizeof(int)) || !probe_out_ptr(pAutoinc, sizeof(int))) {
        return SQLITE_MISUSE_;
    }
    const char *dt = nullptr, *cs = nullptr;
    int r = h->table_column_metadata(db, zDbName, zTableName, zColName,
                                     pzDataType ? &dt : nullptr, pzCollSeq ? &cs : nullptr,
                                     pNotNull, pPrimaryKey, pAutoinc);
    if (r == SQLITE_OK_) {
        const char *gdt = pzDataType ? sq_guest_cstr(dt) : nullptr;
        const char *gcs = pzCollSeq ? sq_guest_cstr(cs) : nullptr;
        if ((pzDataType && dt && !gdt) || (pzCollSeq && cs && !gcs)) return SQLITE_NOMEM_;
        if (pzDataType) (void)tt_poke_copy(pzDataType, &gdt, sizeof(gdt));
        if (pzCollSeq) (void)tt_poke_copy(pzCollSeq, &gcs, sizeof(gcs));
    }
    return r;
}

static CDECL int tt_sqlite3_test_control(int op, ...)
{
    auto *h = sq();
    if (!h->test_control) return SQLITE_ERROR_;
    tt_va_list ap;
    tt_va_start(ap, op);
    int r = SQLITE_ERROR_;
    switch (op) {
    case 5:  /* SQLITE_TESTCTRL_PRNG_SAVE */
    case 6:  /* SQLITE_TESTCTRL_PRNG_RESTORE */
    case 22: /* SQLITE_TESTCTRL_BYTEORDER */
    case 23: /* SQLITE_TESTCTRL_ISINIT */
    case 28: /* SQLITE_TESTCTRL_PRNG_SEED */
        r = h->test_control(op);
        break;
    case 11: /* SQLITE_TESTCTRL_PENDING_BYTE (unsigned int) */
    {
        unsigned int v = __builtin_va_arg(ap, unsigned int);
        r = h->test_control(op, v);
        break;
    }
    case 12: /* SQLITE_TESTCTRL_ASSERT (int) */
    case 13: /* SQLITE_TESTCTRL_ALWAYS (int) */
    case 14: /* SQLITE_TESTCTRL_JSON_SELFCHECK (int) */
    case 17: /* SQLITE_TESTCTRL_INTERNAL_FUNCTIONS (int) */
    case 18: /* SQLITE_TESTCTRL_LOCALTIME_FAULT (int) */
    case 19: /* SQLITE_TESTCTRL_ONCE_RESET_THRESHOLD (int) */
    case 20: /* SQLITE_TESTCTRL_NEVER_CORRUPT (int) */
    case 29: /* SQLITE_TESTCTRL_EXTRA_SCHEMA_CHECKS (int) */
    {
        int v = __builtin_va_arg(ap, int);
        r = h->test_control(op, v);
        break;
    }
    case 15: /* SQLITE_TESTCTRL_OPTIMIZATIONS (sqlite3*, unsigned int) */
    {
        sqlite3 *db = __builtin_va_arg(ap, sqlite3 *);
        unsigned int mask = __builtin_va_arg(ap, unsigned int);
        r = sq_valid(db, SQ_KIND_DB) ? h->test_control(op, db, mask) : SQLITE_MISUSE_;
        break;
    }
    case 24: /* SQLITE_TESTCTRL_SORTER_MMAP (sqlite3*, int) */
    {
        sqlite3 *db = __builtin_va_arg(ap, sqlite3 *);
        int sz = __builtin_va_arg(ap, int);
        r = sq_valid(db, SQ_KIND_DB) ? h->test_control(op, db, sz) : SQLITE_MISUSE_;
        break;
    }
    case 25: /* SQLITE_TESTCTRL_IMPOSTER (sqlite3*, const char*, int, int) */
    {
        sqlite3 *db = __builtin_va_arg(ap, sqlite3 *);
        const char *zDb = __builtin_va_arg(ap, const char *);
        int onOff = __builtin_va_arg(ap, int);
        int tnum = __builtin_va_arg(ap, int);
        r = (sq_valid(db, SQ_KIND_DB) && probe_cstr_opt(zDb)) ? h->test_control(op, db, zDb, onOff, tnum) : SQLITE_MISUSE_;
        break;
    }
    case 27: /* SQLITE_TESTCTRL_RESULT_INTREAL (sqlite3_context*) */
    {
        sqlite3_context *ctx = __builtin_va_arg(ap, sqlite3_context *);
        r = ctx ? h->test_control(op, ctx) : SQLITE_MISUSE_;
        break;
    }
    case 30: /* SQLITE_TESTCTRL_SEEK_COUNT (sqlite3_stmt*) */
    {
        sqlite3_stmt *stmt = __builtin_va_arg(ap, sqlite3_stmt *);
        r = sq_valid(stmt, SQ_KIND_STMT) ? h->test_control(op, stmt) : 0;
        break;
    }
    case 31: /* SQLITE_TESTCTRL_TRACEFLAGS (int, unsigned*) */
    {
        int op2 = __builtin_va_arg(ap, int);
        unsigned int *pOut = __builtin_va_arg(ap, unsigned int *);
        r = probe_out_ptr(pOut, sizeof(unsigned int)) ? h->test_control(op, op2, pOut) : SQLITE_MISUSE_;
        break;
    }
    case 32: /* SQLITE_TESTCTRL_TUNE (int, int) */
    {
        int id = __builtin_va_arg(ap, int);
        int val = __builtin_va_arg(ap, int);
        r = h->test_control(op, id, val);
        break;
    }
    default:
        r = SQLITE_ERROR_;
        break;
    }
    tt_va_end(ap);
    return r;
}

static WINAPI void tt_sqlite3_thread_cleanup(void) { auto *h = sq(); if (h->thread_cleanup) h->thread_cleanup(); }
static WINAPI int tt_sqlite3_threadsafe(void) { auto *h = sq(); return h->threadsafe ? h->threadsafe() : 1; }
static WINAPI int tt_sqlite3_total_changes(sqlite3 *db) { auto *h = sq(); return (h->total_changes && sq_valid(db, SQ_KIND_DB)) ? h->total_changes(db) : 0; }
static WINAPI sqlite3_int64 tt_sqlite3_total_changes64(sqlite3 *db)
{
    auto *h = sq();
    if (!sq_valid(db, SQ_KIND_DB)) return 0;
    if (h->total_changes64) return h->total_changes64(db);
    return h->total_changes ? h->total_changes(db) : 0;
}

static WINAPI void *tt_sqlite3_trace(sqlite3 *db, GuestTraceCb cb, void *arg)
{
    auto *h = sq();
    if (!h->trace || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return nullptr;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return nullptr;
    void *prev = nullptr;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        prev = hk->trace_arg;
        hk->trace_cb = cb;
        hk->trace_arg = arg;
    }
    h->trace(db, cb ? sysv_trace_tramp : nullptr, cb ? db : nullptr);
    return prev;
}

static WINAPI int tt_sqlite3_trace_v2(sqlite3 *db, unsigned uMask, GuestTraceV2Cb cb, void *pCtx)
{
    auto *h = sq();
    if (!h->trace_v2 || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return SQLITE_MISUSE_;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return SQLITE_NOMEM_;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        hk->trace_v2_cb = cb;
        hk->trace_v2_arg = pCtx;
    }
    return h->trace_v2(db, uMask, cb ? sysv_trace_v2_tramp : nullptr, cb ? db : nullptr);
}

static WINAPI int tt_sqlite3_transfer_bindings(sqlite3_stmt *from, sqlite3_stmt *to)
{
    auto *h = sq();
    return (h->transfer_bindings && sq_valid(from, SQ_KIND_STMT) && sq_valid(to, SQ_KIND_STMT)) ? h->transfer_bindings(from, to) : SQLITE_MISUSE_;
}
static WINAPI int tt_sqlite3_txn_state(sqlite3 *db, const char *zSchema)
{
    auto *h = sq();
    if (!h->txn_state || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zSchema)) return -1;
    return h->txn_state(db, zSchema);
}

static WINAPI void *tt_sqlite3_update_hook(sqlite3 *db, GuestUpdateCb cb, void *arg)
{
    auto *h = sq();
    if (!h->update_hook || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return nullptr;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return nullptr;
    void *prev = nullptr;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        prev = hk->update_arg;
        hk->update_cb = cb;
        hk->update_arg = arg;
    }
    h->update_hook(db, cb ? sysv_update_tramp : nullptr, cb ? db : nullptr);
    return prev;
}

static WINAPI int tt_sqlite3_uri_boolean(sqlite3_filename f, const char *zParam, int bDefault)
{
    auto *h = sq();
    if (!h->uri_boolean || !probe_cstr_opt(zParam)) return bDefault;
    return h->uri_boolean(f, zParam, bDefault);
}
static WINAPI sqlite3_int64 tt_sqlite3_uri_int64(sqlite3_filename f, const char *zParam, sqlite3_int64 bDefault)
{
    auto *h = sq();
    if (!h->uri_int64 || !probe_cstr_opt(zParam)) return bDefault;
    return h->uri_int64(f, zParam, bDefault);
}
static WINAPI const char *tt_sqlite3_uri_key(sqlite3_filename f, int n) { auto *h = sq(); return h->uri_key ? sq_guest_cstr(h->uri_key(f, n)) : nullptr; }
static WINAPI const char *tt_sqlite3_uri_parameter(sqlite3_filename f, const char *zParam)
{
    auto *h = sq();
    if (!h->uri_parameter || !probe_cstr_opt(zParam)) return nullptr;
    return sq_guest_cstr(h->uri_parameter(f, zParam));
}

static WINAPI void *tt_sqlite3_user_data(sqlite3_context *ctx)
{
    auto *h = sq();
    if (!h->user_data || !ctx) return nullptr;
    void *raw = h->user_data(ctx);
    if (!raw) return nullptr;
    tt::SysvScopedLock lk(g_func_ctx_mutex);
    if (g_func_ctx_set.count(raw)) {
        return static_cast<FuncCtx *>(raw)->guest_pApp;
    }
    return raw;
}

static WINAPI const void *tt_sqlite3_value_blob(sqlite3_value *v) { auto *h = sq(); if (!h->value_blob) return nullptr; const void *p = h->value_blob(v); return sq_guest_blob(p, h->value_bytes ? h->value_bytes(v) : 0); }
static WINAPI int tt_sqlite3_value_bytes(sqlite3_value *v) { auto *h = sq(); return h->value_bytes ? h->value_bytes(v) : 0; }
static WINAPI int tt_sqlite3_value_bytes16(sqlite3_value *v) { auto *h = sq(); return h->value_bytes16 ? h->value_bytes16(v) : 0; }
static WINAPI double tt_sqlite3_value_double(sqlite3_value *v) { auto *h = sq(); return h->value_double ? h->value_double(v) : 0.0; }
static WINAPI sqlite3_value *tt_sqlite3_value_dup(const sqlite3_value *v)
{
    auto *h = sq();
    sqlite3_value *r = h->value_dup ? h->value_dup(v) : nullptr;
    if (r) sq_reg(r, SQ_KIND_VALUE);
    return r;
}
static WINAPI int tt_sqlite3_value_encoding(sqlite3_value *v) { auto *h = sq(); return h->value_encoding ? h->value_encoding(v) : 1; }
static WINAPI void tt_sqlite3_value_free(sqlite3_value *v) { auto *h = sq(); if (h->value_free && sq_unreg(v, SQ_KIND_VALUE)) h->value_free(v); }
static WINAPI int tt_sqlite3_value_frombind(sqlite3_value *v) { auto *h = sq(); return h->value_frombind ? h->value_frombind(v) : 0; }
static WINAPI int tt_sqlite3_value_int(sqlite3_value *v) { auto *h = sq(); return h->value_int ? h->value_int(v) : 0; }
static WINAPI sqlite3_int64 tt_sqlite3_value_int64(sqlite3_value *v) { auto *h = sq(); return h->value_int64 ? h->value_int64(v) : 0; }
static WINAPI int tt_sqlite3_value_nochange(sqlite3_value *v) { auto *h = sq(); return h->value_nochange ? h->value_nochange(v) : 0; }
static WINAPI int tt_sqlite3_value_numeric_type(sqlite3_value *v) { auto *h = sq(); return h->value_numeric_type ? h->value_numeric_type(v) : 5; }
static WINAPI void *tt_sqlite3_value_pointer(sqlite3_value *v, const char *type)
{
    auto *h = sq();
    if (!h->value_pointer || !probe_cstr_opt(type)) return nullptr;
    return h->value_pointer(v, type);
}
static WINAPI unsigned int tt_sqlite3_value_subtype(sqlite3_value *v) { auto *h = sq(); return h->value_subtype ? h->value_subtype(v) : 0; }
static WINAPI const unsigned char *tt_sqlite3_value_text(sqlite3_value *v) { auto *h = sq(); return h->value_text ? reinterpret_cast<const unsigned char *>(sq_guest_cstr(reinterpret_cast<const char *>(h->value_text(v)))) : nullptr; }
static WINAPI const void *tt_sqlite3_value_text16(sqlite3_value *v) { auto *h = sq(); return h->value_text16 ? sq_guest_wstr(h->value_text16(v)) : nullptr; }
static WINAPI const void *tt_sqlite3_value_text16be(sqlite3_value *v) { auto *h = sq(); return h->value_text16be ? sq_guest_wstr(h->value_text16be(v)) : nullptr; }
static WINAPI const void *tt_sqlite3_value_text16le(sqlite3_value *v) { auto *h = sq(); return h->value_text16le ? sq_guest_wstr(h->value_text16le(v)) : nullptr; }
static WINAPI int tt_sqlite3_value_type(sqlite3_value *v) { auto *h = sq(); return h->value_type ? h->value_type(v) : 5; }

static WINAPI sqlite3_vfs *tt_sqlite3_vfs_find(const char *zVfsName)
{
    auto *h = sq();
    if (!h->vfs_find || !probe_cstr_opt(zVfsName)) return nullptr;
    const char *name = zVfsName;
    if (name && (strcmp(name, "win32") == 0 || strcmp(name, "win32-longpath") == 0)) name = nullptr;
    sqlite3_vfs *vfs = h->vfs_find(name);
    if (vfs) {
        tt::SysvScopedLock lk(g_vfs_mutex);
        if (!g_host_vfs_set.count(vfs) && tt::try_hash_insert_probe(g_host_vfs_set))
            g_host_vfs_set.insert(vfs);
    }
    return vfs;
}
static WINAPI int tt_sqlite3_vfs_register(sqlite3_vfs *vfs, int makeDflt)
{
    auto *h = sq();
    if (!vfs) return SQLITE_MISUSE_;
    if (!h->vfs_register) return SQLITE_ERROR_;
    /* Only allow re-registering known host SysV VFS objects; never pass a raw guest WINAPI VFS table to SysV SQLite */
    bool known = false;
    {
        tt::SysvScopedLock lk(g_vfs_mutex);
        known = (g_host_vfs_set.count(vfs) != 0);
    }
    if (!known) return SQLITE_ERROR_;
    return h->vfs_register(vfs, makeDflt);
}
static WINAPI int tt_sqlite3_vfs_unregister(sqlite3_vfs *vfs)
{
    auto *h = sq();
    if (!h->vfs_unregister || !vfs) return SQLITE_OK_;
    bool known = false;
    {
        tt::SysvScopedLock lk(g_vfs_mutex);
        known = (g_host_vfs_set.count(vfs) != 0);
    }
    /* SQLite spec: unregistering an unregistered or NULL VFS is a no-op returning SQLITE_OK */
    if (!known) return SQLITE_OK_;
    return h->vfs_unregister(vfs);
}

static WINAPI char *tt_sqlite3_vmprintf(const char *zFormat, void *ap)
{
    if (!zFormat || !probe_cstr_opt(zFormat)) return nullptr;
    tt::TryBuf out;
    return format_sqlite_va(zFormat, ap, out) ? alloc_sqlite_str(out) : nullptr;
}

static WINAPI char *tt_sqlite3_vsnprintf(int n, char *zBuf, const char *zFormat, void *ap)
{
    if (n <= 0 || !zBuf) return zBuf;
    if (!probe_out_ptr(zBuf, static_cast<size_t>(n)) || !zFormat || !probe_cstr_opt(zFormat)) return zBuf;
    tt::TryBuf out;
    (void)format_sqlite_va(zFormat, ap, out);
    size_t copy = std::min<size_t>(out.size(), static_cast<size_t>(n - 1));
    if (copy) memcpy(zBuf, out.data(), copy);
    zBuf[copy] = '\0';
    return zBuf;
}

static WINAPI const char *tt_sqlite3_vtab_collation(sqlite3_index_info *info, int idx) { auto *h = sq(); return h->vtab_collation ? sq_guest_cstr(h->vtab_collation(info, idx)) : nullptr; }

static CDECL int tt_sqlite3_vtab_config(sqlite3 *db, int op, ...)
{
    auto *h = sq();
    if (!h->vtab_config || !sq_valid(db, SQ_KIND_DB)) return SQLITE_MISUSE_;
    tt_va_list ap;
    tt_va_start(ap, op);
    int r = SQLITE_ERROR_;
    switch (op) {
    case 1: /* SQLITE_VTAB_CONSTRAINT_SUPPORT */
    {
        int onoff = __builtin_va_arg(ap, int);
        r = h->vtab_config(db, op, onoff);
        break;
    }
    case 2: /* SQLITE_VTAB_INNOCUOUS */
    case 3: /* SQLITE_VTAB_DIRECTONLY */
    case 4: /* SQLITE_VTAB_USES_ALL_SCHEMAS */
        r = h->vtab_config(db, op);
        break;
    default:
        r = SQLITE_ERROR_;
        break;
    }
    tt_va_end(ap);
    return r;
}

static WINAPI int tt_sqlite3_vtab_distinct(sqlite3_index_info *info) { auto *h = sq(); return h->vtab_distinct ? h->vtab_distinct(info) : 0; }
static WINAPI int tt_sqlite3_vtab_in(sqlite3_index_info *info, int iCons, int bHandle) { auto *h = sq(); return h->vtab_in ? h->vtab_in(info, iCons, bHandle) : 0; }
static WINAPI int tt_sqlite3_vtab_in_first(sqlite3_value *pVal, sqlite3_value **ppOut)
{
    auto *h = sq();
    if (!h->vtab_in_first || !probe_out_ptr(ppOut, sizeof(*ppOut))) return SQLITE_MISUSE_;
    return h->vtab_in_first(pVal, ppOut);
}
static WINAPI int tt_sqlite3_vtab_in_next(sqlite3_value *pVal, sqlite3_value **ppOut)
{
    auto *h = sq();
    if (!h->vtab_in_next || !probe_out_ptr(ppOut, sizeof(*ppOut))) return SQLITE_MISUSE_;
    return h->vtab_in_next(pVal, ppOut);
}
static WINAPI int tt_sqlite3_vtab_nochange(sqlite3_context *ctx) { auto *h = sq(); return (h->vtab_nochange && ctx) ? h->vtab_nochange(ctx) : 0; }
static WINAPI int tt_sqlite3_vtab_on_conflict(sqlite3 *db) { auto *h = sq(); return (h->vtab_on_conflict && sq_valid(db, SQ_KIND_DB)) ? h->vtab_on_conflict(db) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_vtab_rhs_value(sqlite3_index_info *info, int idx, sqlite3_value **ppVal)
{
    auto *h = sq();
    if (!h->vtab_rhs_value || !probe_out_ptr(ppVal, sizeof(*ppVal))) return SQLITE_MISUSE_;
    return h->vtab_rhs_value(info, idx, ppVal);
}

static WINAPI int tt_sqlite3_wal_autocheckpoint(sqlite3 *db, int n) { auto *h = sq(); return (h->wal_autocheckpoint && sq_valid(db, SQ_KIND_DB)) ? h->wal_autocheckpoint(db, n) : SQLITE_MISUSE_; }
static WINAPI int tt_sqlite3_wal_checkpoint(sqlite3 *db, const char *zDb)
{
    auto *h = sq();
    if (!h->wal_checkpoint || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zDb)) return SQLITE_MISUSE_;
    return h->wal_checkpoint(db, zDb);
}
static WINAPI int tt_sqlite3_wal_checkpoint_v2(sqlite3 *db, const char *zDb, int eMode, int *pnLog, int *pnCkpt)
{
    auto *h = sq();
    if (!h->wal_checkpoint_v2 || !sq_valid(db, SQ_KIND_DB) || !probe_cstr_opt(zDb) || !probe_out_ptr(pnLog, sizeof(int)) || !probe_out_ptr(pnCkpt, sizeof(int))) return SQLITE_MISUSE_;
    return h->wal_checkpoint_v2(db, zDb, eMode, pnLog, pnCkpt);
}

static WINAPI void *tt_sqlite3_wal_hook(sqlite3 *db, GuestWalCb cb, void *arg)
{
    auto *h = sq();
    if (!h->wal_hook || !sq_valid(db, SQ_KIND_DB) || !cb_fn_ok(cb)) return nullptr;
    auto hk = get_or_create_db_hooks(db);
    if (!hk) return nullptr;
    void *prev = nullptr;
    {
        tt::SysvScopedWrLock lk(hook_shard(db).lock);
        prev = hk->wal_arg;
        hk->wal_cb = cb;
        hk->wal_arg = arg;
    }
    h->wal_hook(db, cb ? sysv_wal_tramp : nullptr, cb ? db : nullptr);
    return prev;
}

/* ---- Windows-specific sqlite3_win32_* exports (11 functions) ---- */
static char *sqlite_dup_bytes(const void *src, size_t bytes, bool reg = true)
{
    auto *h = sq();
    void *p = h->malloc64 ? h->malloc64(static_cast<sqlite3_uint64>(bytes)) : tt_heap_alloc(bytes, false);
    if (!p) return nullptr;
    memcpy(p, src, bytes);
    if (reg) sq_reg(p, SQ_KIND_ALLOC);
    return static_cast<char *>(p);
}

static WINAPI char *tt_sqlite3_win32_mbcs_to_utf8_v2(const char *zFilename, int useAnsi)
{
    if (!zFilename || !probe_cstr_opt(zFilename)) return nullptr;
    unsigned cp = useAnsi ? tt_acp : tt_oemcp;
    tt::Malloc<char> u(tt_a2u(zFilename, -1, cp));
    if (!u.get()) return nullptr;
    return sqlite_dup_bytes(u.get(), strlen(u.get()) + 1);
}

static WINAPI char *tt_sqlite3_win32_mbcs_to_utf8(const char *zFilename)
{
    return tt_sqlite3_win32_mbcs_to_utf8_v2(zFilename, 1);
}

static WINAPI char *tt_sqlite3_win32_utf8_to_mbcs_v2(const char *zFilename, int useAnsi)
{
    if (!zFilename || !probe_cstr_opt(zFilename)) return nullptr;
    unsigned cp = useAnsi ? tt_acp : tt_oemcp;
    tt::Malloc<char> a(tt_u2a(zFilename, -1, cp));
    if (!a.get()) return nullptr;
    return sqlite_dup_bytes(a.get(), strlen(a.get()) + 1);
}

static WINAPI char *tt_sqlite3_win32_utf8_to_mbcs(const char *zFilename)
{
    return tt_sqlite3_win32_utf8_to_mbcs_v2(zFilename, 1);
}

static WINAPI char *tt_sqlite3_win32_unicode_to_utf8(const WCHAR *zWide)
{
    if (!zWide || !probe_wstr_opt(zWide)) return nullptr;
    tt::U8 u(zWide);
    if (!u.c_str()) return nullptr;
    return sqlite_dup_bytes(u.c_str(), strlen(u.c_str()) + 1);
}

static WINAPI WCHAR *tt_sqlite3_win32_utf8_to_unicode(const char *zUtf8)
{
    if (!zUtf8 || !probe_cstr_opt(zUtf8)) return nullptr;
    tt::U16 w(zUtf8);
    if (!w.c_str()) return nullptr;
    size_t len = tt_wcslen(w.c_str());
    return reinterpret_cast<WCHAR *>(sqlite_dup_bytes(w.c_str(), (len + 1) * sizeof(WCHAR)));
}

static WINAPI int tt_sqlite3_win32_set_directory8(DWORD type, const char *zValue)
{
    auto *h = sq();
    if (type != 1 && type != 2) return SQLITE_ERROR_;
    std::string zsnap;
    if (zValue) {
        bool oom = false;
        if (!tt_peek_guest_astr(zValue, zsnap, false, &oom))
            return oom ? SQLITE_NOMEM_ : SQLITE_ERROR_;
    }

#ifdef __x86_64__
    char **target = (type == 1) ? &g_sqlite3_data_directory : &g_sqlite3_temp_directory;
#else
    Sqlite3LowData *low = sqlite3_low_data();
    if (!low) return SQLITE_NOMEM_;
    char **target = (type == 1) ? &low->data_directory : &low->temp_directory;
#endif
    char **host_target = (type == 1) ? h->host_data_directory : h->host_temp_directory;

    char *new_win = nullptr;
    char *new_host = nullptr;
    if (!zsnap.empty()) {
        new_win = sqlite_dup_bytes(zsnap.c_str(), zsnap.size() + 1, false);
        if (!new_win) return SQLITE_NOMEM_;
        std::string unix_dir = translate_sqlite_path_utf8(zsnap.c_str());
        new_host = sqlite_dup_bytes(unix_dir.c_str(), unix_dir.size() + 1, false);
        if (!new_host) {
            if (h->free_fn) h->free_fn(new_win); else tt_heap_free(new_win);
            return SQLITE_NOMEM_;
        }
    }

    tt::SysvScopedLock lk(g_global_cb_mutex);
    if (*target) { if (h->free_fn) h->free_fn(*target); else tt_heap_free(*target); }
    *target = new_win;
    if (host_target) {
        if (*host_target) { if (h->free_fn) h->free_fn(*host_target); else tt_heap_free(*host_target); }
        *host_target = new_host;
    } else if (new_host) {
        if (h->free_fn) h->free_fn(new_host); else tt_heap_free(new_host);
    }
    return SQLITE_OK_;
}

static WINAPI int tt_sqlite3_win32_set_directory16(DWORD type, const void *zValue)
{
    if (type != 1 && type != 2) return SQLITE_ERROR_;
    if (!zValue) return tt_sqlite3_win32_set_directory8(type, nullptr);
    std::u16string wsnap;
    bool oom = false;
    if (!tt_peek_guest_wstr(static_cast<const WCHAR *>(zValue), wsnap, false, &oom))
        return oom ? SQLITE_NOMEM_ : SQLITE_ERROR_;
    tt::U8 u(reinterpret_cast<const WCHAR *>(wsnap.c_str()));
    if (!u.c_str()) return SQLITE_NOMEM_;
    return tt_sqlite3_win32_set_directory8(type, u.c_str());
}

static WINAPI int tt_sqlite3_win32_set_directory(DWORD type, void *zValue)
{
    return tt_sqlite3_win32_set_directory16(type, zValue);
}

static WINAPI void tt_sqlite3_win32_sleep(DWORD ms)
{
    auto fn = TT_BUILTIN_FN("kernel32", Sleep, void, DWORD);
    if (fn) fn(static_cast<DWORD>(ms));
    else if (sq()->sleep) sq()->sleep(static_cast<int>(ms));
}

static WINAPI void tt_sqlite3_win32_write_debug(const char *zBuf, int nBuf)
{
    if (__builtin_expect(tt_debug, 0) && zBuf && nBuf > 0 && probe_in_ptr(zBuf, static_cast<size_t>(nBuf)))
        TT_TRACE("winsqlite3: %.*s", nBuf, zBuf);
}

/* builtin_module, before a program can see winsqlite3.dll: its data export sqlite3_version says the host library's version.
 * (Was a constructor: every program start opened libsqlite3 and looked up 300 names in it) */
void tt_winsqlite3_init(void) { sq(); }

/* Reclaim SqliteTrampPool slots & stale callback-pointer keys belonging to an unloaded guest module. */
extern "C" void tt_winsqlite3_module_unloaded(const void *base, size_t size)
{
    if (!base || !size || !__atomic_load_n(&g_tramp_live, __ATOMIC_ACQUIRE)) return;
    uintptr_t lo = reinterpret_cast<uintptr_t>(base);
    uintptr_t hi = (size > UINTPTR_MAX - lo) ? UINTPTR_MAX : lo + size;
    {
        tt::SysvScopedLock lk(g_dtor_mutex);
        for (auto it = g_dtor_map.begin(); it != g_dtor_map.end(); ) {
            uintptr_t addr = reinterpret_cast<uintptr_t>(it->first);
            if (addr >= lo && addr < hi) {
                g_dtor_tramp_set.erase(it->second);
                g_dtor_pool.release(reinterpret_cast<void *>(it->second));
                it = g_dtor_map.erase(it);
                __atomic_sub_fetch(&g_tramp_live, 1u, __ATOMIC_RELAXED);
            } else {
                ++it;
            }
        }
    }
    {
        tt::SysvScopedLock lk(g_shadow_mutex);
        for (auto it = g_shadow_map.begin(); it != g_shadow_map.end(); ) {
            uintptr_t addr = reinterpret_cast<uintptr_t>(it->first);
            if (addr >= lo && addr < hi) {
                g_shadow_pool.release(reinterpret_cast<void *>(it->second));
                it = g_shadow_map.erase(it);
                __atomic_sub_fetch(&g_tramp_live, 1u, __ATOMIC_RELAXED);
            } else {
                ++it;
            }
        }
    }
    {
        tt::SysvScopedLock op_lk(g_auto_ext_op_mutex);
        for (;;) {
            HostAutoExtEntry tramp = nullptr;
            {
                tt::SysvScopedLock lk(g_global_cb_mutex);
                for (auto it = g_auto_ext_map.begin(); it != g_auto_ext_map.end(); ++it) {
                    uintptr_t addr = reinterpret_cast<uintptr_t>(it->first);
                    if (addr >= lo && addr < hi) {
                        tramp = it->second;
                        g_auto_ext_map.erase(it);
                        __atomic_sub_fetch(&g_tramp_live, 1u, __ATOMIC_RELAXED);
                        break;
                    }
                }
            }
            if (!tramp) break;
            if (g_sq.cancel_auto_extension) g_sq.cancel_auto_extension(tramp);
            {
                tt::SysvScopedLock lk(g_global_cb_mutex);
                bool busy = __atomic_load_n(&g_auto_ext_open_inflight, __ATOMIC_SEQ_CST) != 0;
                g_auto_ext_pool.release(reinterpret_cast<void *>(tramp), busy);
                if (!busy) g_auto_ext_pool.drain_retired();
            }
        }
    }
}

/* ==========================================================================
 * Export table: all 294 REAL-Wine exports of winsqlite3.dll
 * ========================================================================== */
TT_EXPORTS("winsqlite3", winsqlite3,
    TT_X(sqlite3_aggregate_count),
    TT_X(sqlite3_auto_extension),
    TT_X(sqlite3_autovacuum_pages),
    TT_X(sqlite3_backup_finish),
    TT_X(sqlite3_backup_init),
    TT_X(sqlite3_backup_pagecount),
    TT_X(sqlite3_backup_remaining),
    TT_X(sqlite3_backup_step),
    TT_X(sqlite3_bind_blob),
    TT_X(sqlite3_bind_blob64),
    TT_X(sqlite3_bind_double),
    TT_X(sqlite3_bind_int),
    TT_X(sqlite3_bind_int64),
    TT_X(sqlite3_bind_null),
    TT_X(sqlite3_bind_parameter_count),
    TT_X(sqlite3_bind_parameter_index),
    TT_X(sqlite3_bind_parameter_name),
    TT_X(sqlite3_bind_pointer),
    TT_X(sqlite3_bind_text),
    TT_X(sqlite3_bind_text16),
    TT_X(sqlite3_bind_text64),
    TT_X(sqlite3_bind_value),
    TT_X(sqlite3_bind_zeroblob),
    TT_X(sqlite3_bind_zeroblob64),
    TT_X(sqlite3_blob_bytes),
    TT_X(sqlite3_blob_close),
    TT_X(sqlite3_blob_open),
    TT_X(sqlite3_blob_read),
    TT_X(sqlite3_blob_reopen),
    TT_X(sqlite3_blob_write),
    TT_X(sqlite3_busy_handler),
    TT_X(sqlite3_busy_timeout),
    TT_X(sqlite3_cancel_auto_extension),
    TT_X(sqlite3_changes),
    TT_X(sqlite3_changes64),
    TT_X(sqlite3_clear_bindings),
    TT_X(sqlite3_close),
    TT_X(sqlite3_close_v2),
    TT_X(sqlite3_collation_needed),
    TT_X(sqlite3_collation_needed16),
    TT_X(sqlite3_column_blob),
    TT_X(sqlite3_column_bytes),
    TT_X(sqlite3_column_bytes16),
    TT_X(sqlite3_column_count),
    TT_X(sqlite3_column_database_name),
    TT_X(sqlite3_column_database_name16),
    TT_X(sqlite3_column_decltype),
    TT_X(sqlite3_column_decltype16),
    TT_X(sqlite3_column_double),
    TT_X(sqlite3_column_int),
    TT_X(sqlite3_column_int64),
    TT_X(sqlite3_column_name),
    TT_X(sqlite3_column_name16),
    TT_X(sqlite3_column_origin_name),
    TT_X(sqlite3_column_origin_name16),
    TT_X(sqlite3_column_table_name),
    TT_X(sqlite3_column_table_name16),
    TT_X(sqlite3_column_text),
    TT_X(sqlite3_column_text16),
    TT_X(sqlite3_column_type),
    TT_X(sqlite3_column_value),
    TT_X(sqlite3_commit_hook),
    TT_X(sqlite3_compileoption_get),
    TT_X(sqlite3_compileoption_used),
    TT_X(sqlite3_complete),
    TT_X(sqlite3_complete16),
    TT_X(sqlite3_config),
    TT_X(sqlite3_context_db_handle),
    TT_X(sqlite3_create_collation),
    TT_X(sqlite3_create_collation16),
    TT_X(sqlite3_create_collation_v2),
    TT_X(sqlite3_create_filename),
    TT_X(sqlite3_create_function),
    TT_X(sqlite3_create_function16),
    TT_X(sqlite3_create_function_v2),
    TT_X(sqlite3_create_module),
    TT_X(sqlite3_create_module_v2),
    TT_X(sqlite3_create_window_function),
    TT_X(sqlite3_data_count),
#ifdef __x86_64__
    { "sqlite3_data_directory", (void *)&g_sqlite3_data_directory },
#endif
    TT_X(sqlite3_database_file_object),
    TT_X(sqlite3_db_cacheflush),
    TT_X(sqlite3_db_config),
    TT_X(sqlite3_db_filename),
    TT_X(sqlite3_db_handle),
    TT_X(sqlite3_db_mutex),
    TT_X(sqlite3_db_name),
    TT_X(sqlite3_db_readonly),
    TT_X(sqlite3_db_release_memory),
    TT_X(sqlite3_db_status),
    TT_X(sqlite3_db_status64),
    TT_X(sqlite3_declare_vtab),
    TT_X(sqlite3_deserialize),
    TT_X(sqlite3_drop_modules),
    TT_X(sqlite3_enable_load_extension),
    TT_X(sqlite3_enable_shared_cache),
    TT_X(sqlite3_errcode),
    TT_X(sqlite3_errmsg),
    TT_X(sqlite3_errmsg16),
    TT_X(sqlite3_error_offset),
    TT_X(sqlite3_errstr),
    TT_X(sqlite3_exec),
    TT_X(sqlite3_expanded_sql),
    TT_X(sqlite3_expired),
    TT_X(sqlite3_extended_errcode),
    TT_X(sqlite3_extended_result_codes),
    TT_X(sqlite3_file_control),
    TT_X(sqlite3_filename_database),
    TT_X(sqlite3_filename_journal),
    TT_X(sqlite3_filename_wal),
    TT_X(sqlite3_finalize),
    TT_X(sqlite3_free),
    TT_X(sqlite3_free_filename),
    TT_X(sqlite3_free_table),
#ifdef __x86_64__
    { "sqlite3_fts3_may_be_corrupt", (void *)&g_sqlite3_fts3_may_be_corrupt },
#endif
    TT_X(sqlite3_get_autocommit),
    TT_X(sqlite3_get_auxdata),
    TT_X(sqlite3_get_clientdata),
    TT_X(sqlite3_get_table),
    TT_X(sqlite3_global_recover),
    TT_X(sqlite3_hard_heap_limit64),
    TT_X(sqlite3_initialize),
    TT_X(sqlite3_interrupt),
    TT_X(sqlite3_is_interrupted),
    TT_X(sqlite3_keyword_check),
    TT_X(sqlite3_keyword_count),
    TT_X(sqlite3_keyword_name),
    TT_X(sqlite3_last_insert_rowid),
    TT_X(sqlite3_libversion),
    TT_X(sqlite3_libversion_number),
    TT_X(sqlite3_limit),
    TT_X(sqlite3_load_extension),
    TT_X(sqlite3_log),
    TT_X(sqlite3_malloc),
    TT_X(sqlite3_malloc64),
    TT_X(sqlite3_memory_alarm),
    TT_X(sqlite3_memory_highwater),
    TT_X(sqlite3_memory_used),
    TT_X(sqlite3_mprintf),
    TT_X(sqlite3_msize),
    TT_X(sqlite3_mutex_alloc),
    TT_X(sqlite3_mutex_enter),
    TT_X(sqlite3_mutex_free),
    TT_X(sqlite3_mutex_leave),
    TT_X(sqlite3_mutex_try),
    TT_X(sqlite3_next_stmt),
    TT_X(sqlite3_open),
    TT_X(sqlite3_open16),
    TT_X(sqlite3_open_v2),
    TT_X(sqlite3_os_end),
    TT_X(sqlite3_os_init),
    TT_X(sqlite3_overload_function),
    TT_X(sqlite3_prepare),
    TT_X(sqlite3_prepare16),
    TT_X(sqlite3_prepare16_v2),
    TT_X(sqlite3_prepare16_v3),
    TT_X(sqlite3_prepare_v2),
    TT_X(sqlite3_prepare_v3),
    TT_X(sqlite3_profile),
    TT_X(sqlite3_progress_handler),
    TT_X(sqlite3_randomness),
    TT_X(sqlite3_realloc),
    TT_X(sqlite3_realloc64),
    TT_X(sqlite3_release_memory),
    TT_X(sqlite3_reset),
    TT_X(sqlite3_reset_auto_extension),
    TT_X(sqlite3_result_blob),
    TT_X(sqlite3_result_blob64),
    TT_X(sqlite3_result_double),
    TT_X(sqlite3_result_error),
    TT_X(sqlite3_result_error16),
    TT_X(sqlite3_result_error_code),
    TT_X(sqlite3_result_error_nomem),
    TT_X(sqlite3_result_error_toobig),
    TT_X(sqlite3_result_int),
    TT_X(sqlite3_result_int64),
    TT_X(sqlite3_result_null),
    TT_X(sqlite3_result_pointer),
    TT_X(sqlite3_result_subtype),
    TT_X(sqlite3_result_text),
    TT_X(sqlite3_result_text16),
    TT_X(sqlite3_result_text16be),
    TT_X(sqlite3_result_text16le),
    TT_X(sqlite3_result_text64),
    TT_X(sqlite3_result_value),
    TT_X(sqlite3_result_zeroblob),
    TT_X(sqlite3_result_zeroblob64),
    TT_X(sqlite3_rollback_hook),
    TT_X(sqlite3_rtree_geometry_callback),
    TT_X(sqlite3_rtree_query_callback),
    TT_X(sqlite3_serialize),
    TT_X(sqlite3_set_authorizer),
    TT_X(sqlite3_set_auxdata),
    TT_X(sqlite3_set_clientdata),
    TT_X(sqlite3_set_errmsg),
    TT_X(sqlite3_set_last_insert_rowid),
    TT_X(sqlite3_setlk_timeout),
    TT_X(sqlite3_shutdown),
    TT_X(sqlite3_sleep),
    TT_X(sqlite3_snprintf),
    TT_X(sqlite3_soft_heap_limit),
    TT_X(sqlite3_soft_heap_limit64),
    TT_X(sqlite3_sourceid),
    TT_X(sqlite3_sql),
    TT_X(sqlite3_status),
    TT_X(sqlite3_status64),
    TT_X(sqlite3_step),
    TT_X(sqlite3_stmt_busy),
    TT_X(sqlite3_stmt_explain),
    TT_X(sqlite3_stmt_isexplain),
    TT_X(sqlite3_stmt_readonly),
    TT_X(sqlite3_stmt_status),
    TT_X(sqlite3_str_append),
    TT_X(sqlite3_str_appendall),
    TT_X(sqlite3_str_appendchar),
    TT_X(sqlite3_str_appendf),
    TT_X(sqlite3_str_errcode),
    TT_X(sqlite3_str_finish),
    TT_X(sqlite3_str_length),
    TT_X(sqlite3_str_new),
    TT_X(sqlite3_str_reset),
    TT_X(sqlite3_str_value),
    TT_X(sqlite3_str_vappendf),
    TT_X(sqlite3_strglob),
    TT_X(sqlite3_stricmp),
    TT_X(sqlite3_strlike),
    TT_X(sqlite3_strnicmp),
    TT_X(sqlite3_system_errno),
    TT_X(sqlite3_table_column_metadata),
#ifdef __x86_64__
    { "sqlite3_temp_directory", (void *)&g_sqlite3_temp_directory },
#endif
    TT_X(sqlite3_test_control),
    TT_X(sqlite3_thread_cleanup),
    TT_X(sqlite3_threadsafe),
    TT_X(sqlite3_total_changes),
    TT_X(sqlite3_total_changes64),
    TT_X(sqlite3_trace),
    TT_X(sqlite3_trace_v2),
    TT_X(sqlite3_transfer_bindings),
    TT_X(sqlite3_txn_state),
    TT_X(sqlite3_update_hook),
    TT_X(sqlite3_uri_boolean),
    TT_X(sqlite3_uri_int64),
    TT_X(sqlite3_uri_key),
    TT_X(sqlite3_uri_parameter),
    TT_X(sqlite3_user_data),
    TT_X(sqlite3_value_blob),
    TT_X(sqlite3_value_bytes),
    TT_X(sqlite3_value_bytes16),
    TT_X(sqlite3_value_double),
    TT_X(sqlite3_value_dup),
    TT_X(sqlite3_value_encoding),
    TT_X(sqlite3_value_free),
    TT_X(sqlite3_value_frombind),
    TT_X(sqlite3_value_int),
    TT_X(sqlite3_value_int64),
    TT_X(sqlite3_value_nochange),
    TT_X(sqlite3_value_numeric_type),
    TT_X(sqlite3_value_pointer),
    TT_X(sqlite3_value_subtype),
    TT_X(sqlite3_value_text),
    TT_X(sqlite3_value_text16),
    TT_X(sqlite3_value_text16be),
    TT_X(sqlite3_value_text16le),
    TT_X(sqlite3_value_type),
#ifdef __x86_64__
    { "sqlite3_version", (void *)g_sqlite3_version },
#endif
    TT_X(sqlite3_vfs_find),
    TT_X(sqlite3_vfs_register),
    TT_X(sqlite3_vfs_unregister),
    TT_X(sqlite3_vmprintf),
    TT_X(sqlite3_vsnprintf),
    TT_X(sqlite3_vtab_collation),
    TT_X(sqlite3_vtab_config),
    TT_X(sqlite3_vtab_distinct),
    TT_X(sqlite3_vtab_in),
    TT_X(sqlite3_vtab_in_first),
    TT_X(sqlite3_vtab_in_next),
    TT_X(sqlite3_vtab_nochange),
    TT_X(sqlite3_vtab_on_conflict),
    TT_X(sqlite3_vtab_rhs_value),
    TT_X(sqlite3_wal_autocheckpoint),
    TT_X(sqlite3_wal_checkpoint),
    TT_X(sqlite3_wal_checkpoint_v2),
    TT_X(sqlite3_wal_hook),
    TT_X(sqlite3_win32_mbcs_to_utf8),
    TT_X(sqlite3_win32_mbcs_to_utf8_v2),
    TT_X(sqlite3_win32_set_directory),
    TT_X(sqlite3_win32_set_directory16),
    TT_X(sqlite3_win32_set_directory8),
    TT_X(sqlite3_win32_sleep),
    TT_X(sqlite3_win32_unicode_to_utf8),
    TT_X(sqlite3_win32_utf8_to_mbcs),
    TT_X(sqlite3_win32_utf8_to_mbcs_v2),
    TT_X(sqlite3_win32_utf8_to_unicode),
    TT_X(sqlite3_win32_write_debug))

#ifndef __x86_64__
static tt_export winsqlite3_data_exp[4];
static tt_export_table winsqlite3_data_tab = { "winsqlite3", winsqlite3_data_exp, 4, NULL };
__attribute__((constructor)) static void winsqlite3_data_init(void)
{
    Sqlite3LowData *d = sqlite3_low_data();
    if (!d) return;
    winsqlite3_data_exp[0] = { "sqlite3_data_directory",      (void *)&d->data_directory };
    winsqlite3_data_exp[1] = { "sqlite3_fts3_may_be_corrupt", (void *)&d->fts3_may_be_corrupt };
    winsqlite3_data_exp[2] = { "sqlite3_temp_directory",      (void *)&d->temp_directory };
    winsqlite3_data_exp[3] = { "sqlite3_version",             (void *)d->version };
    tt_register_exports(&winsqlite3_data_tab);
}
#endif
