/*
 * apphelp.dll: Application Compatibility (SDB Shim Database Engine & Apphelp Client)
 *
 * Implements the Windows SDB v2.1 binary database engine (create, read, write,
 * string table deduplication, DWORD/String indexing, TagRef mapping, querying,
 * PE file attribute extraction, AppCompat data packing/unpacking, database
 * registration, per-application compatibility layers, and SE_* shim hooks).
 */
#include "titania.h"
#define TT_BL_CACHED(dll, name) ({ static void *tt_bl_slot_ = nullptr; tt_cached_builtin(&tt_bl_slot_, "" dll, "" name); })
#include "util/guid.h"
#include "util/pe_view.h"
#include "com.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "util/lru_map.h"
#include "util/file_save.h"
#include "util/host_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"

namespace {

/* ---- alignment-safe untrusted pointer helpers ---- */

bool read_guid(const void *p, GUID *out)
{
    if (!p || !tt_mem_readable(p, sizeof(GUID))) return false;
    memcpy(out, p, sizeof(GUID));
    return true;
}

void store_u32(void *p, DWORD v) { memcpy(p, &v, sizeof(DWORD)); }
void store_u64(void *p, UINT64 v) { memcpy(p, &v, sizeof(UINT64)); }
void store_ptr(void *p, const void *v) { memcpy(p, &v, sizeof(const void *)); }

bool probe_wstr(const WCHAR *s, bool *out_empty = nullptr)
{
    size_t len = 0;
    if (!tt_safe_wcsnlen(s, SIZE_MAX, &len)) return false;
    if (out_empty) *out_empty = (len == 0);
    return true;
}

bool read_wstr(const WCHAR *s, std::u16string &out, size_t max_chars = 0)
{
    (void)max_chars;
    return tt_peek_guest_wstr(s, out);
}

bool is_valid_file_handle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    typedef DWORD (WINAPI *GetFileType_t)(HANDLE);
    const GetFileType_t get_type = (GetFileType_t)TT_BL_CACHED("kernel32", "GetFileType");
    if (!get_type) return true;
    DWORD saved = tt_get_last_error();
    DWORD ft = get_type(h);
    tt_set_last_error(saved);
    return ft != 0;
}

void *guest_heap_alloc(size_t bytes)
{
    typedef HANDLE (WINAPI *get_heap_t)(void);
    typedef void *(WINAPI *heap_alloc_t)(HANDLE, DWORD, SIZE_T);
    const get_heap_t fn_get = (get_heap_t)TT_BL_CACHED("kernel32", "GetProcessHeap");
    const heap_alloc_t fn_alloc = (heap_alloc_t)TT_BL_CACHED("kernel32", "HeapAlloc");
    if (!fn_get || !fn_alloc) return nullptr;
    HANDLE h = fn_get();
    return h ? fn_alloc(h, 0x00000008u /* HEAP_ZERO_MEMORY */, bytes) : nullptr;
}

void guest_heap_free(void *ptr)
{
    if (!ptr) return;
    typedef HANDLE (WINAPI *get_heap_t)(void);
    typedef BOOL (WINAPI *heap_free_t)(HANDLE, DWORD, void *);
    const get_heap_t fn_get = (get_heap_t)TT_BL_CACHED("kernel32", "GetProcessHeap");
    const heap_free_t fn_free = (heap_free_t)TT_BL_CACHED("kernel32", "HeapFree");
    if (!fn_get || !fn_free) return;
    HANDLE h = fn_get();
    if (h) fn_free(h, 0, ptr);
}

/* ---- SDB Types & Constants ---- */

typedef void *HSDB;
typedef void *PDB;
typedef DWORD TAGREF;
typedef DWORD TAGID;
typedef WORD  TAG;
typedef DWORD INDEXID;

constexpr TAGID   TAGID_NULL_              = 0x00000000u;
constexpr TAGID   TAGID_ROOT_              = 0x00000000u;
constexpr TAGREF  TAGREF_NULL_             = 0x00000000u;
constexpr TAG     TAG_NULL_                = 0x0000u;
constexpr INDEXID INDEXID_NULL_            = 0x00000000u;

constexpr WORD TAG_TYPE_MASK_              = 0xF000u;
constexpr WORD TAG_TYPE_NULL_              = 0x1000u;
constexpr WORD TAG_TYPE_BYTE_              = 0x2000u;
constexpr WORD TAG_TYPE_WORD_              = 0x3000u;
constexpr WORD TAG_TYPE_DWORD_             = 0x4000u;
constexpr WORD TAG_TYPE_QWORD_             = 0x5000u;
constexpr WORD TAG_TYPE_STRINGREF_         = 0x6000u;
constexpr WORD TAG_TYPE_LIST_              = 0x7000u;
constexpr WORD TAG_TYPE_STRING_            = 0x8000u;
constexpr WORD TAG_TYPE_BINARY_            = 0x9000u;

/* Common SDB Tags */
constexpr TAG TAG_INCLUDE_                 = 0x1001u;
constexpr TAG TAG_GENERAL_                 = 0x1002u;
constexpr TAG TAG_MATCH_LOGIC_NOT_         = 0x1003u;
constexpr TAG TAG_APPLY_ALL_SHIMS_         = 0x1004u;
constexpr TAG TAG_USE_SERVICE_PACK_FILES_  = 0x1005u;
constexpr TAG TAG_MITIGATION_OS_           = 0x1006u;
constexpr TAG TAG_BLOCK_UPGRADE_           = 0x1007u;
constexpr TAG TAG_INCLUDEEXCLUDEDLL_       = 0x1008u;

constexpr TAG TAG_MATCH_MODE_              = 0x3001u;
constexpr TAG TAG_INDEX_TAG_               = 0x3801u;
constexpr TAG TAG_INDEX_KEY_               = 0x3802u;

constexpr TAG TAG_SIZE_                    = 0x4001u;
constexpr TAG TAG_OFFSET_                  = 0x4002u;
constexpr TAG TAG_CHECKSUM_                = 0x4003u;
constexpr TAG TAG_SHIM_TAGID_              = 0x4004u;
constexpr TAG TAG_PATCH_TAGID_             = 0x4005u;
constexpr TAG TAG_MODULE_TYPE_             = 0x4006u;
constexpr TAG TAG_VERDATEHI_               = 0x4007u;
constexpr TAG TAG_VERDATELO_               = 0x4008u;
constexpr TAG TAG_VERFILEOS_               = 0x4009u;
constexpr TAG TAG_VERFILETYPE_             = 0x400Au;
constexpr TAG TAG_PE_CHECKSUM_             = 0x400Bu;
constexpr TAG TAG_PREVOSMAJORVER_          = 0x400Cu;
constexpr TAG TAG_PREVOSMINORVER_          = 0x400Du;
constexpr TAG TAG_PREVOSPLATFORMID_        = 0x400Eu;
constexpr TAG TAG_PREVOSBUILDNO_           = 0x400Fu;
constexpr TAG TAG_PROBLEMSEVERITY_         = 0x4010u;
constexpr TAG TAG_HTMLHELPID_              = 0x4011u;
constexpr TAG TAG_INDEX_FLAGS_             = 0x401Eu;
constexpr TAG TAG_DATA_VALUETYPE_          = 0x4021u;
constexpr TAG TAG_DATA_DWORD_              = 0x4022u;
constexpr TAG TAG_OS_PLATFORM_             = 0x4023u;
constexpr TAG TAG_LINKER_VERSION_          = 0x401Au;
constexpr TAG TAG_LINK_DATE_               = 0x401Bu;
constexpr TAG TAG_UPTO_LINK_DATE_          = 0x401Cu;
constexpr TAG TAG_VER_LANGUAGE_            = 0x401Du;

constexpr TAG TAG_TIME_                    = 0x5001u;
constexpr TAG TAG_BIN_FILE_VERSION_        = 0x5002u;
constexpr TAG TAG_BIN_PRODUCT_VERSION_     = 0x5003u;
constexpr TAG TAG_MODTIME_                 = 0x5004u;
constexpr TAG TAG_FLAG_MASK_KERNEL_        = 0x5005u;
constexpr TAG TAG_UPTO_BIN_PRODUCT_VERSION_= 0x5006u;
constexpr TAG TAG_DATA_QWORD_              = 0x5007u;
constexpr TAG TAG_FLAG_MASK_USER_          = 0x5008u;
constexpr TAG TAG_FLAGS_NTVDM1_            = 0x5009u;
constexpr TAG TAG_FLAGS_NTVDM2_            = 0x500Au;
constexpr TAG TAG_FLAGS_NTVDM3_            = 0x500Bu;
constexpr TAG TAG_FLAG_MASK_SHELL_         = 0x500Cu;
constexpr TAG TAG_UPTO_BIN_FILE_VERSION_   = 0x500Du;
constexpr TAG TAG_FLAG_MASK_FUSION_        = 0x500Eu;

constexpr TAG TAG_NAME_                    = 0x6001u;
constexpr TAG TAG_DESCRIPTION_             = 0x6002u;
constexpr TAG TAG_MODULE_                  = 0x6003u;
constexpr TAG TAG_API_                     = 0x6004u;
constexpr TAG TAG_VENDOR_                  = 0x6005u;
constexpr TAG TAG_APP_NAME_                = 0x6006u;
constexpr TAG TAG_COMMAND_LINE_            = 0x6008u;
constexpr TAG TAG_COMPANY_NAME_            = 0x6009u;
constexpr TAG TAG_DLLFILE_                 = 0x600Au;
constexpr TAG TAG_WILDCARD_NAME_           = 0x600Bu;
constexpr TAG TAG_PRODUCT_NAME_            = 0x6010u;
constexpr TAG TAG_PRODUCT_VERSION_         = 0x6011u;
constexpr TAG TAG_FILE_DESCRIPTION_        = 0x6012u;
constexpr TAG TAG_FILE_VERSION_            = 0x6013u;
constexpr TAG TAG_ORIGINAL_FILENAME_       = 0x6014u;
constexpr TAG TAG_INTERNAL_NAME_           = 0x6015u;
constexpr TAG TAG_LEGAL_COPYRIGHT_         = 0x6016u;
constexpr TAG TAG_16BIT_DESCRIPTION_       = 0x6017u;
constexpr TAG TAG_APPHELP_DETAILS_         = 0x6018u;
constexpr TAG TAG_LINK_URL_                = 0x6019u;
constexpr TAG TAG_LINK_TEXT_               = 0x601Au;
constexpr TAG TAG_APPHELP_TITLE_           = 0x601Bu;
constexpr TAG TAG_APPHELP_CONTACT_         = 0x601Cu;
constexpr TAG TAG_SXS_MANIFEST_            = 0x601Du;
constexpr TAG TAG_DATA_STRING_             = 0x601Eu;
constexpr TAG TAG_MSI_TRANSFORM_FILE_      = 0x601Fu;
constexpr TAG TAG_16BIT_MODULE_NAME_       = 0x6020u;
constexpr TAG TAG_LAYER_DISPLAYNAME_       = 0x6021u;
constexpr TAG TAG_COMPILER_VERSION_        = 0x6022u;
constexpr TAG TAG_ACTION_TYPE_             = 0x6023u;
constexpr TAG TAG_EXPORT_NAME_             = 0x6024u;

constexpr TAG TAG_DATABASE_                = 0x7001u;
constexpr TAG TAG_LIBRARY_                 = 0x7002u;
constexpr TAG TAG_INEXCLUDE_               = 0x7003u;
constexpr TAG TAG_SHIM_                    = 0x7004u;
constexpr TAG TAG_PATCH_                   = 0x7005u;
constexpr TAG TAG_APP_                     = 0x7006u;
constexpr TAG TAG_EXE_                     = 0x7007u;
constexpr TAG TAG_MATCHING_FILE_           = 0x7008u;
constexpr TAG TAG_SHIM_REF_                = 0x7009u;
constexpr TAG TAG_PATCH_REF_               = 0x700Au;
constexpr TAG TAG_LAYER_                   = 0x700Bu;
constexpr TAG TAG_FILE_                    = 0x700Cu;
constexpr TAG TAG_APPHELP_                 = 0x700Du;
constexpr TAG TAG_LINK_                    = 0x700Eu;
constexpr TAG TAG_DATA_                    = 0x700Fu;
constexpr TAG TAG_MSI_TRANSFORM_           = 0x7010u;
constexpr TAG TAG_MSI_TRANSFORM_REF_       = 0x7011u;
constexpr TAG TAG_MSI_PACKAGE_             = 0x7012u;
constexpr TAG TAG_FLAG_                    = 0x7013u;
constexpr TAG TAG_MSI_CUSTOM_ACTION_       = 0x7014u;
constexpr TAG TAG_FLAG_REF_                = 0x7015u;
constexpr TAG TAG_ACTION_                  = 0x7016u;
constexpr TAG TAG_LOOKUP_                  = 0x7017u;
constexpr TAG TAG_CONTEXT_                 = 0x7018u;
constexpr TAG TAG_CONTEXT_REF_             = 0x7019u;
constexpr TAG TAG_STRINGTABLE_             = 0x7801u;
constexpr TAG TAG_INDEXES_                 = 0x7802u;
constexpr TAG TAG_INDEX_                   = 0x7803u;

constexpr TAG TAG_STRINGTABLE_ITEM_        = 0x8801u;

constexpr TAG TAG_PATCH_BITS_              = 0x9002u;
constexpr TAG TAG_FILE_BITS_               = 0x9003u;
constexpr TAG TAG_EXE_ID_                  = 0x9004u;
constexpr TAG TAG_DATA_BITS_               = 0x9005u;
constexpr TAG TAG_MSI_PACKAGE_ID_          = 0x9006u;
constexpr TAG TAG_DATABASE_ID_             = 0x9007u;
constexpr TAG TAG_FIX_ID_                  = 0x9008u;
constexpr TAG TAG_APP_ID_                  = 0x9011u;
constexpr TAG TAG_INDEX_BITS_              = 0x9801u;

constexpr DWORD SDB_MAX_EXES_              = 16u;
constexpr DWORD SDB_MAX_LAYERS_            = 8u;
constexpr DWORD SDB_MAX_SDBS_              = 16u;
constexpr DWORD HID_DATABASE_FULLPATH_     = 0x00000002u;
constexpr DWORD HID_NO_DATABASE_           = 0x00000004u;
constexpr DWORD SDB_DATABASE_MAIN_SHIM_    = 0x80030000u;
constexpr DWORD SDB_DATABASE_MAIN_MSI_     = 0x80020000u;
constexpr DWORD SDB_DATABASE_MAIN_DRIVERS_ = 0x80040000u;
constexpr DWORD SDB_PATH_DOS_              = 0u;
constexpr DWORD SDB_PATH_NT_               = 1u;
constexpr DWORD SDB_MAGIC_                 = 0x66626473u; /* 'sdbf' */
constexpr size_t SDB_HEADER_SIZE_          = 12u;
constexpr DWORD GPLK_USER_                 = 1u;
constexpr DWORD GPLK_MACHINE_              = 2u;
constexpr DWORD PERM_LAYER_VALID_FLAGS_    = 0x7u;
constexpr DWORD TAGREF_DB_MASK_            = 0xF0000000u;
constexpr DWORD TAGREF_TI_MASK_            = 0x0FFFFFFFu;
constexpr DWORD TAGREF_LOCAL_DB_           = 0x80000000u;
constexpr DWORD SDB_INDEX_UNIQUE_KEY_      = 0x00000001u;
constexpr DWORD ATTRIBUTE_AVAILABLE_       = 0x00000001u;
constexpr DWORD ATTRIBUTE_FAILED_          = 0x00000002u;

/* Standard Windows SDB GUIDs */
TT_GUID(GUID_SYSMAIN_SDB, 0x11111111, 0x1111, 0x1111, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11);
TT_GUID(GUID_MSIMAIN_SDB, 0x22222222, 0x2222, 0x2222, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22);
TT_GUID(GUID_DRVMAIN_SDB, 0x33333333, 0x3333, 0x3333, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33);

static const char16_t APPCOMPAT_LAYERS_KEY[] = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";
static const char16_t APPCOMPAT_CUSTOM_KEY[] = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\InstalledSDB";

typedef LONG (WINAPI *apphelp_reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *apphelp_reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *apphelp_reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *apphelp_reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *apphelp_reg_delval_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *apphelp_reg_delkey_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *apphelp_reg_enumkey_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
typedef LONG (WINAPI *apphelp_reg_close_t)(HANDLE);

struct SDBQUERYRESULT_ {
    TAGREF atrExes[SDB_MAX_EXES_];
    DWORD  adwExeFlags[SDB_MAX_EXES_];
    TAGREF atrLayers[SDB_MAX_LAYERS_];
    DWORD  dwLayerFlags;
    TAGREF trApphelp;
    DWORD  dwExeCount;
    DWORD  dwLayerCount;
    GUID   guidID;
    DWORD  dwFlags;
    DWORD  dwCustomSDBMap;
    GUID   rgGuidDB[SDB_MAX_SDBS_];
};
static_assert(sizeof(SDBQUERYRESULT_) == 456, "SDBQUERYRESULT ABI size");

struct alignas(8) FIND_INFO_ {
    TAGID     tiIndex;
    TAGID     tiCurrent;
    TAGID     tiEndIndex;
    BOOL      bUnindexed;
    DWORD     dwIndexRec;
    DWORD     dwFlags;
    alignas(8) ULONGLONG ullKey;
    union {
        LPCWSTR szName;
        DWORD   dwName;
        GUID   *pguidName;
    };
};
static_assert(offsetof(FIND_INFO_, ullKey) == 24, "FIND_INFO ullKey offset");

struct alignas(8) ATTRINFO_ {
    TAG   tAttrID;
    DWORD dwFlags;
    union {
        alignas(8) ULONGLONG ullAttr;
        DWORD     dwAttr;
        LPWSTR    lpAttr;
    };
};
static_assert(sizeof(ATTRINFO_) == 16, "ATTRINFO ABI size");
static_assert(offsetof(ATTRINFO_, ullAttr) == 8, "ATTRINFO union offset");

struct alignas(8) DB_INFORMATION_ {
    DWORD   dwFlags;
    DWORD   dwMajor;
    DWORD   dwMinor;
    LPWSTR  pszDescription;
    GUID    guidDB;
    DWORD   dwRuntimePlatform;
    DWORD   dwOSPlatform;
    alignas(8) ULONGLONG qwTimeStamp;
};

struct APPHELP_DATA_ {
    DWORD  dwFlags;
    DWORD  dwSeverity;
    DWORD  dwHTMLHelpID;
    LPWSTR szAppName;
    TAGREF trExe;
    LPWSTR szURL;
    LPWSTR szLink;
    LPWSTR szAppTitle;
    LPWSTR szContact;
    LPWSTR szDetails;
    DWORD  dwData;
    BOOL   bSPEntry;
};
static_assert(sizeof(APPHELP_DATA_) == (TT_64 ? 80 : 48), "APPHELP_DATA ABI size");
static_assert(offsetof(APPHELP_DATA_, trExe) == (TT_64 ? 24 : 16), "APPHELP_DATA trExe offset");

#pragma pack(push, 1)
struct INDEX_RECORD_ {
    ULONGLONG ullKey;
    TAGID     tiRef;
};
#pragma pack(pop)
static_assert(sizeof(INDEX_RECORD_) == 12, "INDEX_RECORD packed size");

struct PackedAppCompatData {
    DWORD           dwMagic;      /* 'ACPD' = 0x44504341 */
    DWORD           cbSize;
    SDBQUERYRESULT_ query;
};
constexpr DWORD ACPD_MAGIC_ = 0x44504341u;

/* ---- SDB Write Index State ---- */

struct WriteIndexEntry {
    INDEXID id = 0;
    TAG     tWhich = 0;
    TAG     tKey = 0;
    DWORD   dwEntries = 0;
    BOOL    bUniqueKey = FALSE;
    bool    active = false;
    size_t  bits_data_off = 0; /* offset inside PdbEntry::data where INDEX_RECORD array starts */
    std::vector<INDEX_RECORD_> records;
};

struct PdbEntry {
    std::u16string path;
    std::vector<BYTE> data;
    bool for_write = false;
    bool indexes_header_written = false;
    size_t indexes_list_off = 0;
    std::vector<WriteIndexEntry> write_indexes;
    /* String table deduplication while writing */
    std::unordered_map<std::u16string, TAGID> strtab_map;
    std::vector<BYTE> strtab_bytes;
    /* Open write list stack (offsets of TAG_TYPE_LIST tags) */
    std::vector<size_t> open_lists;
    /* Cached TAG_STRINGTABLE offset for reading */
    size_t cached_strtab_data_off = 0;
    size_t cached_strtab_data_len = 0;
    bool   strtab_scanned = false;
    /* Runtime entry flags */
    std::unordered_map<TAGID, DWORD> entry_flags;
};

struct SdbEntry {
    DWORD flags = 0;
    std::u16string path;
    PDB main_pdb = nullptr;
    PDB local_pdb = nullptr;
    std::vector<PDB> custom_pdbs;
    std::unordered_map<TAGREF, std::u16string> active_matches;
};

struct ApphelpInfoHandle {
    HSDB hsdb = nullptr;
    GUID guid_db = {};
    GUID guid_id = {};
    DWORD html_help_id = 0;
    DWORD severity = 0;
    std::u16string title;
    std::u16string vendor;
    std::u16string details;
    std::u16string link_url;
    std::u16string link_text;
};

pthread_mutex_t sdb_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, SdbEntry> sdb_handles;
uint32_t sdb_next_id = 1;

pthread_mutex_t pdb_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, PdbEntry> pdb_handles;
uint32_t pdb_next_id = 1;

pthread_mutex_t apphelp_info_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, ApphelpInfoHandle> apphelp_info_handles;
uint32_t apphelp_info_next_id = 1;

pthread_mutex_t perm_layer_lock = PTHREAD_MUTEX_INITIALIZER;

pthread_mutex_t se_lock = PTHREAD_MUTEX_INITIALIZER;
DWORD g_se_shim_count = 0;
DWORD g_se_max_shim_count = 64;
DWORD g_debug_level = 0;
int g_se_init_phase = 0;
tt::LruMap<void *, uint8_t> g_se_loaded_entries;
std::unordered_set<void *> g_se_shim_dlls;
std::unordered_map<std::u16string, DWORD> g_entry_flags;

/* ---- String & Path Utilities ---- */

bool u16_ascii_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

bool is_wspace(char16_t c)
{
    return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n';
}

void split_layer_tokens(const std::u16string &src, std::vector<std::u16string> &out)
{
    size_t i = 0, n = src.size();
    while (i < n) {
        while (i < n && is_wspace(src[i])) i++;
        size_t start = i;
        while (i < n && !is_wspace(src[i])) i++;
        if (i > start) {
            std::u16string tok = src.substr(start, i - start);
            bool dup = false;
            for (const auto &e : out) {
                if (u16_ascii_ieq(e, tok)) { dup = true; break; }
            }
            if (!dup) out.push_back(std::move(tok));
        }
    }
}

std::u16string join_layer_tokens(const std::vector<std::u16string> &tokens)
{
    std::u16string out;
    for (size_t i = 0; i < tokens.size(); i++) {
        if (i) out.push_back(u' ');
        out.append(tokens[i]);
    }
    return out;
}

std::u16string basename_u16(const std::u16string &path)
{
    size_t pos = path.find_last_of(u"\\/");
    return pos == std::u16string::npos ? path : path.substr(pos + 1);
}

std::u16string normalize_sdb_path(const std::u16string &raw, DWORD path_type)
{
    if (path_type == SDB_PATH_NT_) {
        static const char16_t nt_pfx[] = u"\\??\\";
        static const char16_t dosdev_pfx[] = u"\\DosDevices\\";
        static const char16_t unc_pfx[] = u"UNC\\";
        static const char16_t sysroot[] = u"\\SystemRoot\\";
        auto strip_dev = [&](size_t plen) -> std::u16string {
            std::u16string rest = raw.substr(plen);
            if (rest.size() >= 4 && u16_ascii_ieq(rest.substr(0, 4), unc_pfx))
                return std::u16string(u"\\\\") + rest.substr(4);
            return rest;
        };
        if (raw.size() >= 4 && u16_ascii_ieq(raw.substr(0, 4), nt_pfx))
            return strip_dev(4);
        constexpr size_t ddlen = sizeof(dosdev_pfx) / sizeof(dosdev_pfx[0]) - 1;
        if (raw.size() >= ddlen && u16_ascii_ieq(raw.substr(0, ddlen), dosdev_pfx))
            return strip_dev(ddlen);
        constexpr size_t srlen = sizeof(sysroot) / sizeof(sysroot[0]) - 1;
        if (raw.size() >= srlen && u16_ascii_ieq(raw.substr(0, srlen), sysroot))
            return std::u16string(u"C:\\Windows\\") + raw.substr(srlen);
    }
    return raw;
}

std::u16string format_guid_u16(const GUID &g) { return tt_guid_format_w(g, false, true); }

bool parse_guid_u16(const std::u16string &s, GUID *out) { return tt_guid_parse_w(s.data(), s.size(), out, TT_GUID_BRACED_ONLY); }

ULONGLONG make_index_key_u16(const std::u16string &s)
{
    ULONGLONG key = 0;
    size_t len = s.size();
    for (size_t i = 0; i < 8; i++) {
        key <<= 8;
        if (i < len) {
            char16_t c = s[i];
            if (c >= u'a' && c <= u'z') c = (char16_t)(c - 32);
            key |= (BYTE)(c & 0xFFu);
        }
    }
    return key;
}

/* ---- Core SDB binary parsing helpers (caller holds pdb_lock) ---- */

bool sdb_parse_tag_header(const std::vector<BYTE> &data, size_t off, size_t limit,
                          WORD *out_tag, size_t *out_hdr_len, size_t *out_data_len)
{
    if (limit > data.size() || off > limit || limit - off < 2) return false;
    WORD tag = 0;
    memcpy(&tag, data.data() + off, sizeof(WORD));
    WORD ttype = tag & TAG_TYPE_MASK_;
    size_t hdr = 2, dlen = 0;
    switch (ttype) {
    case TAG_TYPE_NULL_:      dlen = 0; break;
    case TAG_TYPE_BYTE_:      dlen = 1; break;
    case TAG_TYPE_WORD_:      dlen = 2; break;
    case TAG_TYPE_DWORD_:     dlen = 4; break;
    case TAG_TYPE_QWORD_:     dlen = 8; break;
    case TAG_TYPE_STRINGREF_: dlen = 4; break;
    case TAG_TYPE_LIST_:
    case TAG_TYPE_STRING_:
    case TAG_TYPE_BINARY_: {
        if (limit - off < 6) return false;
        DWORD sz = 0;
        memcpy(&sz, data.data() + off + 2, sizeof(DWORD));
        hdr = 6;
        dlen = (size_t)sz;
        break;
    }
    default:
        return false;
    }
    if (limit - off < hdr || (limit - off) - hdr < dlen) return false;
    if (out_tag) *out_tag = tag;
    if (out_hdr_len) *out_hdr_len = hdr;
    if (out_data_len) *out_data_len = dlen;
    return true;
}

bool pdb_parent_bounds(const std::vector<BYTE> &d, TAGID parent, size_t &child_off, size_t &child_limit)
{
    if (d.size() < SDB_HEADER_SIZE_) return false;
    if (parent == TAGID_ROOT_) {
        child_off = SDB_HEADER_SIZE_;
        child_limit = d.size();
        return true;
    }
    if ((size_t)parent < SDB_HEADER_SIZE_ || (size_t)parent >= d.size()) return false;
    WORD ptag = 0;
    size_t phdr = 0, pdlen = 0;
    if (!sdb_parse_tag_header(d, (size_t)parent, d.size(), &ptag, &phdr, &pdlen)) return false;
    if ((ptag & TAG_TYPE_MASK_) != TAG_TYPE_LIST_) return false;
    size_t start = 0, end = 0;
    if (!tt::checked_add((size_t)parent, phdr, &start) || !tt::checked_add(start, pdlen, &end))
        return false;
    if (end > d.size()) return false;
    child_off = start;
    child_limit = end;
    return true;
}

TAGID pdb_get_first_child_locked(const PdbEntry &e, TAGID parent)
{
    size_t child_off = 0, child_limit = 0;
    if (!pdb_parent_bounds(e.data, parent, child_off, child_limit)) return TAGID_NULL_;
    if (child_off >= child_limit) return TAGID_NULL_;
    if (!sdb_parse_tag_header(e.data, child_off, child_limit, nullptr, nullptr, nullptr))
        return TAGID_NULL_;
    return child_off <= 0xFFFFFFFFu ? (TAGID)child_off : TAGID_NULL_;
}

TAGID pdb_get_next_child_locked(const PdbEntry &e, TAGID parent, TAGID prev)
{
    if (prev == TAGID_NULL_) return TAGID_NULL_;
    size_t child_off = 0, child_limit = 0;
    if (!pdb_parent_bounds(e.data, parent, child_off, child_limit)) return TAGID_NULL_;
    if ((size_t)prev < child_off || (size_t)prev >= child_limit) return TAGID_NULL_;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)prev, child_limit, nullptr, &hdr, &dlen))
        return TAGID_NULL_;
    size_t next_off = 0;
    if (!tt::checked_add((size_t)prev, hdr, &next_off) || !tt::checked_add(next_off, dlen, &next_off))
        return TAGID_NULL_;
    if (next_off >= child_limit) return TAGID_NULL_;
    if (!sdb_parse_tag_header(e.data, next_off, child_limit, nullptr, nullptr, nullptr))
        return TAGID_NULL_;
    return next_off <= 0xFFFFFFFFu ? (TAGID)next_off : TAGID_NULL_;
}

TAG pdb_get_tag_locked(const PdbEntry &e, TAGID ti)
{
    if (ti < SDB_HEADER_SIZE_ || (size_t)ti >= e.data.size()) return TAG_NULL_;
    WORD tag = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, nullptr, nullptr))
        return TAG_NULL_;
    return tag;
}

void pdb_ensure_strtab_locked(PdbEntry &e)
{
    if (e.strtab_scanned && !e.for_write) return;
    e.cached_strtab_data_off = 0;
    e.cached_strtab_data_len = 0;
    TAGID cur = pdb_get_first_child_locked(e, TAGID_ROOT_);
    while (cur != TAGID_NULL_) {
        WORD tag = 0;
        size_t hdr = 0, dlen = 0;
        if (sdb_parse_tag_header(e.data, (size_t)cur, e.data.size(), &tag, &hdr, &dlen) &&
            tag == TAG_STRINGTABLE_) {
            e.cached_strtab_data_off = (size_t)cur + hdr;
            e.cached_strtab_data_len = dlen;
            break;
        }
        cur = pdb_get_next_child_locked(e, TAGID_ROOT_, cur);
    }
    e.strtab_scanned = true;
}

/* Alignment-safe UTF-16LE NUL scan over raw byte buffer */
bool scan_u16_nul(const BYTE *base, size_t byte_len, size_t *out_chars)
{
    if (byte_len < sizeof(WCHAR) || (byte_len & 1u)) return false;
    size_t max_w = byte_len / sizeof(WCHAR);
    for (size_t i = 0; i < max_w; i++) {
        WCHAR ch = 0;
        memcpy(&ch, base + i * sizeof(WCHAR), sizeof(WCHAR));
        if (ch == 0) {
            if (out_chars) *out_chars = i;
            return true;
        }
    }
    return false;
}

std::u16string u16_copy_unaligned(const void *p, size_t n)
{
    std::u16string out;
    if (n && p) {
        out.resize(n);
        memcpy(out.data(), p, n * sizeof(WCHAR));
    }
    return out;
}

/* Returns pointer into PdbEntry::data (or strtab_bytes while writing) and char count excluding NUL */
const WCHAR *pdb_get_string_ptr_locked(PdbEntry &e, TAGID ti, size_t *out_chars = nullptr)
{
    if (ti < SDB_HEADER_SIZE_ || (size_t)ti >= e.data.size()) return nullptr;
    WORD tag = 0;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, &hdr, &dlen))
        return nullptr;
    WORD ttype = tag & TAG_TYPE_MASK_;
    if (ttype == TAG_TYPE_STRING_) {
        const BYTE *base = e.data.data() + (size_t)ti + hdr;
        if (!scan_u16_nul(base, dlen, out_chars)) return nullptr;
        return (const WCHAR *)base;
    }
    if (ttype == TAG_TYPE_STRINGREF_) {
        if (dlen != sizeof(DWORD)) return nullptr;
        DWORD ref = 0;
        memcpy(&ref, e.data.data() + (size_t)ti + hdr, sizeof(DWORD));
        if (e.for_write && !e.strtab_bytes.empty()) {
            WORD stag = 0;
            size_t shdr = 0, sdlen = 0;
            if (!sdb_parse_tag_header(e.strtab_bytes, (size_t)ref, e.strtab_bytes.size(), &stag, &shdr, &sdlen))
                return nullptr;
            if ((stag & TAG_TYPE_MASK_) != TAG_TYPE_STRING_) return nullptr;
            const BYTE *base = e.strtab_bytes.data() + (size_t)ref + shdr;
            if (!scan_u16_nul(base, sdlen, out_chars)) return nullptr;
            return (const WCHAR *)base;
        }
        pdb_ensure_strtab_locked(e);
        if (!e.cached_strtab_data_off || ref >= e.cached_strtab_data_len) return nullptr;
        size_t item_off = 0, item_limit = 0;
        if (!tt::checked_add(e.cached_strtab_data_off, (size_t)ref, &item_off) ||
            !tt::checked_add(e.cached_strtab_data_off, e.cached_strtab_data_len, &item_limit))
            return nullptr;
        WORD stag = 0;
        size_t shdr = 0, sdlen = 0;
        if (!sdb_parse_tag_header(e.data, item_off, item_limit, &stag, &shdr, &sdlen))
            return nullptr;
        if ((stag & TAG_TYPE_MASK_) != TAG_TYPE_STRING_) return nullptr;
        const BYTE *base = e.data.data() + item_off + shdr;
        if (!scan_u16_nul(base, sdlen, out_chars)) return nullptr;
        return (const WCHAR *)base;
    }
    return nullptr;
}

TAGID pdb_find_first_tag_locked(const PdbEntry &e, TAGID parent, TAG tag)
{
    TAGID cur = pdb_get_first_child_locked(e, parent);
    while (cur != TAGID_NULL_) {
        if (pdb_get_tag_locked(e, cur) == tag) return cur;
        cur = pdb_get_next_child_locked(e, parent, cur);
    }
    return TAGID_NULL_;
}

TAGID pdb_find_next_tag_locked(const PdbEntry &e, TAGID parent, TAGID prev)
{
    TAG target = pdb_get_tag_locked(e, prev);
    if (target == TAG_NULL_) return TAGID_NULL_;
    TAGID cur = pdb_get_next_child_locked(e, parent, prev);
    while (cur != TAGID_NULL_) {
        if (pdb_get_tag_locked(e, cur) == target) return cur;
        cur = pdb_get_next_child_locked(e, parent, cur);
    }
    return TAGID_NULL_;
}

TAGID pdb_find_first_named_tag_locked(PdbEntry &e, TAGID parent, TAG find_tag, TAG name_tag, const std::u16string &want_name)
{
    TAGID cur = pdb_find_first_tag_locked(e, parent, find_tag);
    while (cur != TAGID_NULL_) {
        TAGID nti = pdb_find_first_tag_locked(e, cur, name_tag);
        if (nti != TAGID_NULL_) {
            size_t nlen = 0;
            const WCHAR *ns = pdb_get_string_ptr_locked(e, nti, &nlen);
            if (ns) {
                if (u16_ascii_ieq(u16_copy_unaligned(ns, nlen), want_name)) return cur;
            }
        }
        cur = pdb_find_next_tag_locked(e, parent, cur);
    }
    return TAGID_NULL_;
}

DWORD pdb_read_dword_locked(const PdbEntry &e, TAGID ti, DWORD def_val)
{
    if (ti < SDB_HEADER_SIZE_ || (size_t)ti >= e.data.size()) return def_val;
    WORD tag = 0;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, &hdr, &dlen))
        return def_val;
    if ((tag & TAG_TYPE_MASK_) != TAG_TYPE_DWORD_ || dlen != sizeof(DWORD)) return def_val;
    DWORD v = 0;
    memcpy(&v, e.data.data() + (size_t)ti + hdr, sizeof(DWORD));
    return v;
}

WORD pdb_read_word_locked(const PdbEntry &e, TAGID ti, WORD def_val)
{
    if (ti < SDB_HEADER_SIZE_ || (size_t)ti >= e.data.size()) return def_val;
    WORD tag = 0;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, &hdr, &dlen))
        return def_val;
    if ((tag & TAG_TYPE_MASK_) != TAG_TYPE_WORD_ || dlen != sizeof(WORD)) return def_val;
    WORD v = 0;
    memcpy(&v, e.data.data() + (size_t)ti + hdr, sizeof(WORD));
    return v;
}

BYTE pdb_read_byte_locked(const PdbEntry &e, TAGID ti, BYTE def_val)
{
    if (ti < SDB_HEADER_SIZE_ || (size_t)ti >= e.data.size()) return def_val;
    WORD tag = 0;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, &hdr, &dlen))
        return def_val;
    if ((tag & TAG_TYPE_MASK_) != TAG_TYPE_BYTE_ || dlen != sizeof(BYTE)) return def_val;
    return e.data[(size_t)ti + hdr];
}

ULONGLONG pdb_read_qword_locked(const PdbEntry &e, TAGID ti, ULONGLONG def_val)
{
    if (ti < SDB_HEADER_SIZE_ || (size_t)ti >= e.data.size()) return def_val;
    WORD tag = 0;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, &hdr, &dlen))
        return def_val;
    if ((tag & TAG_TYPE_MASK_) != TAG_TYPE_QWORD_ || dlen != sizeof(ULONGLONG)) return def_val;
    ULONGLONG v = 0;
    memcpy(&v, e.data.data() + (size_t)ti + hdr, sizeof(ULONGLONG));
    return v;
}

bool pdb_read_binary_locked(const PdbEntry &e, TAGID ti, BYTE *buf, DWORD buf_size)
{
    if (ti < SDB_HEADER_SIZE_ || (size_t)ti >= e.data.size()) return false;
    WORD tag = 0;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, &hdr, &dlen))
        return false;
    if ((tag & TAG_TYPE_MASK_) != TAG_TYPE_BINARY_) return false;
    if (dlen > buf_size) return false;
    if (dlen > 0) {
        if (!buf || !tt_mem_writable(buf, dlen)) return false;
        memcpy(buf, e.data.data() + (size_t)ti + hdr, dlen);
    }
    return true;
}

/* ---- Write helpers (caller holds pdb_lock) ---- */

bool pdb_reserve_fallible(std::vector<BYTE> &v, size_t need)
{
    if (need > UINT32_MAX) return false;
    return tt::try_vec_grow(v, need);
}

bool pdb_append_bytes(PdbEntry &e, const void *src, size_t n)
{
    size_t next_sz = 0;
    if (!tt::checked_add(e.data.size(), n, &next_sz) || !pdb_reserve_fallible(e.data, next_sz))
        return false;
    if (n) {
        const BYTE *p = (const BYTE *)src;
        e.data.insert(e.data.end(), p, p + n);
    }
    return true;
}

/* Record an index entry if any active index matches parent list's tag and this key tag */
void pdb_maybe_index_tag_locked(PdbEntry &e, TAG key_tag, ULONGLONG key_val)
{
    if (e.open_lists.empty() || e.write_indexes.empty()) return;
    size_t parent_off = e.open_lists.back();
    if (parent_off + 2 > e.data.size()) return;
    TAG parent_tag = 0;
    memcpy(&parent_tag, e.data.data() + parent_off, sizeof(TAG));
    for (auto &ix : e.write_indexes) {
        if (!ix.active) continue;
        if (ix.tWhich == parent_tag && ix.tKey == key_tag) {
            if (ix.records.size() < ix.dwEntries &&
                tt::try_vec_grow(ix.records, ix.records.size() + 1)) {
                INDEX_RECORD_ rec{};
                rec.ullKey = key_val;
                rec.tiRef = (TAGID)parent_off;
                ix.records.push_back(rec);
            }
        }
    }
}

bool pdb_flush_indexes_header_locked(PdbEntry &e)
{
    if (e.indexes_header_written || e.write_indexes.empty()) return true;
    size_t saved = e.data.size();
    e.indexes_list_off = saved;
    WORD tag_indexes = TAG_INDEXES_;
    DWORD zero_sz = 0;
    bool ok = pdb_append_bytes(e, &tag_indexes, 2) && pdb_append_bytes(e, &zero_sz, 4);
    for (auto &ix : e.write_indexes) {
        if (!ok) break;
        size_t idx_off = e.data.size();
        WORD tag_idx = TAG_INDEX_;
        WORD tt = TAG_INDEX_TAG_;
        WORD tk = TAG_INDEX_KEY_;
        WORD tf = TAG_INDEX_FLAGS_;
        DWORD fl = ix.bUniqueKey ? SDB_INDEX_UNIQUE_KEY_ : 0u;
        WORD tb = TAG_INDEX_BITS_;
        size_t bits_sz_s = 0, new_total = 0;
        if (!tt::checked_mul((size_t)ix.dwEntries, sizeof(INDEX_RECORD_), &bits_sz_s) ||
            bits_sz_s > UINT32_MAX) {
            ok = false;
            break;
        }
        DWORD bits_sz = (DWORD)bits_sz_s;
        ok = pdb_append_bytes(e, &tag_idx, 2) && pdb_append_bytes(e, &zero_sz, 4) &&
             pdb_append_bytes(e, &tt, 2) && pdb_append_bytes(e, &ix.tWhich, 2) &&
             pdb_append_bytes(e, &tk, 2) && pdb_append_bytes(e, &ix.tKey, 2) &&
             pdb_append_bytes(e, &tf, 2) && pdb_append_bytes(e, &fl, 4) &&
             pdb_append_bytes(e, &tb, 2) && pdb_append_bytes(e, &bits_sz, 4);
        if (!ok) break;
        ix.bits_data_off = e.data.size();
        if (!tt::checked_add(e.data.size(), bits_sz_s, &new_total) || !pdb_reserve_fallible(e.data, new_total)) {
            ok = false;
            break;
        }
        e.data.resize(new_total, 0);
        DWORD idx_dlen = (DWORD)(e.data.size() - idx_off - 6);
        memcpy(e.data.data() + idx_off + 2, &idx_dlen, 4);
    }
    if (!ok) {
        e.data.resize(saved);
        e.indexes_list_off = 0;
        for (auto &ix : e.write_indexes) ix.bits_data_off = 0;
        return false;
    }
    DWORD all_dlen = (DWORD)(e.data.size() - e.indexes_list_off - 6);
    memcpy(e.data.data() + e.indexes_list_off + 2, &all_dlen, 4);
    e.indexes_header_written = true;
    return true;
}

bool pdb_intern_string_locked(PdbEntry &e, const std::u16string &s, TAGID *out_ref)
{
    auto it = e.strtab_map.find(s);
    if (it != e.strtab_map.end()) { *out_ref = it->second; return true; }
    size_t old_sz = e.strtab_bytes.size();
    size_t byte_len_s = 0, add_sz = 0, new_sz = 0;
    if (!tt::checked_add(s.size(), (size_t)1u, &byte_len_s) ||
        !tt::checked_mul(byte_len_s, sizeof(WCHAR), &byte_len_s) ||
        !tt::checked_add((size_t)6u, byte_len_s, &add_sz) ||
        !tt::checked_add(old_sz, add_sz, &new_sz) ||
        byte_len_s > UINT32_MAX || old_sz > UINT32_MAX ||
        !pdb_reserve_fallible(e.strtab_bytes, new_sz)) {
        return false;
    }
    std::u16string key;
    if (!tt::try_str_reserve(key, s.size())) return false;
    key.assign(s);
    if (!tt::try_hash_insert_probe(e.strtab_map)) return false;
    TAGID off = (TAGID)old_sz;
    WORD item_tag = TAG_STRINGTABLE_ITEM_;
    DWORD byte_len = (DWORD)byte_len_s;
    e.strtab_bytes.resize(new_sz);
    memcpy(e.strtab_bytes.data() + old_sz, &item_tag, 2);
    memcpy(e.strtab_bytes.data() + old_sz + 2, &byte_len, 4);
    if (!s.empty()) memcpy(e.strtab_bytes.data() + old_sz + 6, s.data(), s.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(e.strtab_bytes.data() + old_sz + 6 + s.size() * sizeof(WCHAR), &nul, sizeof(WCHAR));
    e.strtab_map.emplace(std::move(key), off);
    *out_ref = off;
    return true;
}

bool pdb_write_file_to_disk(const std::u16string &path, const std::vector<BYTE> &data)
{
    return !tt_save_file((const WCHAR *)path.c_str(), data.data(), data.size(), 1 /* FILE_SHARE_READ */);
}

bool pdb_read_file_from_disk(const std::u16string &path, std::vector<BYTE> &out)
{
    typedef HANDLE (WINAPI *create_file_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *get_size_ex_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    auto fn_create = (create_file_t)TT_BL_CACHED("kernel32", "CreateFileW");
    auto fn_size = (get_size_ex_t)TT_BL_CACHED("kernel32", "GetFileSizeEx");
    auto fn_close = (close_handle_t)TT_BL_CACHED("kernel32", "CloseHandle");
    if (!fn_create || !fn_size || !fn_close) {
        tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
        return false;
    }
    DWORD saved_gle = tt_get_last_error();
    HANDLE hf = fn_create((const WCHAR *)path.c_str(), 0x80000000u, 3u, nullptr, 3u /* OPEN_EXISTING */, 0x80u, nullptr);
    if (!hf || hf == INVALID_HANDLE_VALUE) {
        tt_set_last_error(saved_gle);
        return false;
    }
    int64_t fsz = 0;
    if (!fn_size(hf, &fsz) || fsz < (int64_t)SDB_HEADER_SIZE_ ||
        (uint64_t)fsz > UINT32_MAX || (uint64_t)fsz > SIZE_MAX) {
        fn_close(hf);
        tt_set_last_error(ERROR_INVALID_DATA);
        return false;
    }
    if ((size_t)fsz > out.max_size() || !tt::try_alloc_probe((size_t)fsz)) {
        fn_close(hf);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    out.reserve((size_t)fsz);
    out.resize((size_t)fsz);
    size_t got_total = 0;
    while (got_total < out.size()) {
        DWORD chunk = (DWORD)std::min<size_t>(out.size() - got_total, 65536u);
        DWORD got = 0;
        if (!tt_file_read_host(hf, out.data() + got_total, chunk, &got, nullptr)) {
            fn_close(hf);
            tt_set_last_error(ERROR_INVALID_DATA);
            return false;
        }
        if (got == 0) break;
        got_total += got;
    }
    fn_close(hf);
    if (got_total < SDB_HEADER_SIZE_) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return false;
    }
    out.resize(got_total);
    DWORD magic = 0;
    memcpy(&magic, out.data() + 8, sizeof(DWORD));
    if (magic != SDB_MAGIC_) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

bool sdb_validate_database(const std::vector<BYTE> &data)
{
    if (data.size() < SDB_HEADER_SIZE_) return false;
    DWORD maj = 0, magic = 0;
    memcpy(&maj, data.data(), sizeof(DWORD));
    memcpy(&magic, data.data() + 8, sizeof(DWORD));
    if (magic != SDB_MAGIC_ || maj < 2u || maj > 3u) return false;
    /* Win11 26100 SdbOpenDatabase walks top-level root tags (e.g. locating TAG_STRINGTABLE) */
    size_t off = SDB_HEADER_SIZE_;
    while (off < data.size()) {
        size_t hdr = 0, dlen = 0;
        if (!sdb_parse_tag_header(data, off, data.size(), nullptr, &hdr, &dlen))
            return false;
        size_t next = 0;
        if (!tt::checked_add(off, hdr, &next) || !tt::checked_add(next, dlen, &next) || next <= off)
            return false;
        off = next;
    }
    return true;
}

PDB pdb_register(PdbEntry &&entry)
{
    pthread_mutex_lock(&pdb_lock);
    uintptr_t token = 0;
    if (tt::try_hash_insert_probe(pdb_handles)) {
        for (uint32_t tries = 0; tries < 0x10000u; tries++) {
            uint32_t id = pdb_next_id++;
            if (id == 0) id = pdb_next_id++;
            uintptr_t cand = (uintptr_t)(0x50440000u ^ (id & 0xFFFFu));
            if (id > 0xFFFFu) cand = (uintptr_t)(0x51000000u | (id & 0x00FFFFFFu));
            if (cand && pdb_handles.find(cand) == pdb_handles.end()) {
                pdb_handles.emplace(cand, std::move(entry));
                token = cand;
                break;
            }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return (PDB)token;
}

bool sdb_valid_handle(HSDB hsdb)
{
    if (!hsdb) return false;
    pthread_mutex_lock(&sdb_lock);
    bool ok = sdb_handles.find((uintptr_t)hsdb) != sdb_handles.end();
    pthread_mutex_unlock(&sdb_lock);
    return ok;
}

bool sdb_resolve_tagref(HSDB hsdb, TAGREF tr, PDB *out_pdb, TAGID *out_ti)
{
    if (!hsdb || tr == TAGREF_NULL_) return false;
    DWORD db_slot = tr & TAGREF_DB_MASK_;
    TAGID ti = tr & TAGREF_TI_MASK_;
    if (ti == TAGID_NULL_) return false;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it == sdb_handles.end()) {
        pthread_mutex_unlock(&sdb_lock);
        return false;
    }
    PDB pdb = nullptr;
    if (db_slot == 0) {
        pdb = it->second.main_pdb;
    } else if (db_slot == TAGREF_LOCAL_DB_) {
        pdb = it->second.local_pdb;
    } else {
        uint32_t idx = (db_slot >> 28) - 1u;
        if (idx < it->second.custom_pdbs.size()) pdb = it->second.custom_pdbs[idx];
    }
    pthread_mutex_unlock(&sdb_lock);
    if (!pdb) return false;
    if (out_pdb) *out_pdb = pdb;
    if (out_ti) *out_ti = ti;
    return true;
}

bool sdb_make_tagref(HSDB hsdb, PDB pdb, TAGID ti, TAGREF *out_tr)
{
    if (!hsdb || !pdb || ti == TAGID_NULL_ || (ti & TAGREF_DB_MASK_)) return false;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it == sdb_handles.end()) {
        pthread_mutex_unlock(&sdb_lock);
        return false;
    }
    DWORD slot = 0xFFFFFFFFu;
    if (it->second.main_pdb == pdb) slot = 0;
    else if (it->second.local_pdb == pdb) slot = TAGREF_LOCAL_DB_;
    else {
        for (size_t i = 0; i < it->second.custom_pdbs.size() && i < 7; i++) {
            if (it->second.custom_pdbs[i] == pdb) {
                slot = (DWORD)((i + 1) << 28);
                break;
            }
        }
    }
    pthread_mutex_unlock(&sdb_lock);
    if (slot == 0xFFFFFFFFu) return false;
    *out_tr = slot | ti;
    return true;
}

/* ---- Perm Layer Registry Helpers ---- */

bool read_perm_layers_hive(HANDLE root, const std::u16string &exe_path, std::vector<std::u16string> &tokens)
{
    auto ropen = (apphelp_reg_open_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
    auto rquery = (apphelp_reg_query_t)TT_BL_CACHED("advapi32", "RegQueryValueExW");
    auto rclose = (apphelp_reg_close_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return false;
    HANDLE hk = nullptr;
    if (ropen(root, (const WCHAR *)APPCOMPAT_LAYERS_KEY, 0, 0x20019 /* KEY_READ */, &hk) != 0)
        return false;
    DWORD rtype = 0, cb = 0;
    bool found = false;
    if (rquery(hk, (const WCHAR *)exe_path.c_str(), nullptr, &rtype, nullptr, &cb) == 0 &&
        (rtype == 1 || rtype == 2) && cb >= sizeof(WCHAR) && cb <= 65536u) {
        size_t wcnt = cb / sizeof(WCHAR);
        std::vector<WCHAR> buf(wcnt + 1, 0);
        if (rquery(hk, (const WCHAR *)exe_path.c_str(), nullptr, &rtype, (BYTE *)buf.data(), &cb) == 0 &&
            (rtype == 1 || rtype == 2) && cb >= sizeof(WCHAR)) {
            size_t got = std::min<size_t>(cb / sizeof(WCHAR), wcnt);
            buf[got] = 0;
            size_t slen = 0;
            while (slen < got && buf[slen] != 0) slen++;
            std::u16string s((const char16_t *)buf.data(), slen);
            size_t before = tokens.size();
            split_layer_tokens(s, tokens);
            found = tokens.size() > before;
        }
    }
    rclose(hk);
    return found;
}

bool set_perm_layer_keys_locked(const std::u16string &exe_path, const std::vector<std::u16string> &tokens, BOOL machine)
{
    HANDLE root = machine ? (HANDLE)(ULONG_PTR)0x80000002 /* HKLM */ : (HANDLE)(ULONG_PTR)0x80000001 /* HKCU */;
    if (tokens.empty()) {
        auto ropen = (apphelp_reg_open_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
        auto rdel = (apphelp_reg_delval_t)TT_BL_CACHED("advapi32", "RegDeleteValueW");
        auto rclose = (apphelp_reg_close_t)TT_BL_CACHED("advapi32", "RegCloseKey");
        if (!ropen || !rdel || !rclose) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }
        HANDLE hk = nullptr;
        LONG r = ropen(root, (const WCHAR *)APPCOMPAT_LAYERS_KEY, 0, 0x0002, &hk);
        if (r == 2) return true;
        if (r != 0) { tt_set_last_error((DWORD)r); return false; }
        r = rdel(hk, (const WCHAR *)exe_path.c_str());
        rclose(hk);
        if (r != 0 && r != 2) { tt_set_last_error((DWORD)r); return false; }
        return true;
    }

    std::u16string joined = join_layer_tokens(tokens);
    auto rcreate = (apphelp_reg_create_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
    auto rset = (apphelp_reg_set_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
    auto rclose = (apphelp_reg_close_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }
    HANDLE hk = nullptr;
    LONG r = rcreate(root, (const WCHAR *)APPCOMPAT_LAYERS_KEY, 0, nullptr, 0, 0x0002, nullptr, &hk, nullptr);
    if (r != 0) { tt_set_last_error((DWORD)r); return false; }
    r = rset(hk, (const WCHAR *)exe_path.c_str(), 0, 1 /* REG_SZ */,
             (const BYTE *)joined.c_str(), (DWORD)((joined.size() + 1) * sizeof(WCHAR)));
    rclose(hk);
    if (r != 0) { tt_set_last_error((DWORD)r); return false; }
    return true;
}

/* ---- Index search helper (caller holds pdb_lock) ---- */

TAGID pdb_find_index_bits_locked(const PdbEntry &e, TAG tWhich, TAG tKey, DWORD *out_flags = nullptr)
{
    TAGID ti_indexes = pdb_find_first_tag_locked(e, TAGID_ROOT_, TAG_INDEXES_);
    if (ti_indexes == TAGID_NULL_) return TAGID_NULL_;
    TAGID ti_idx = pdb_find_first_tag_locked(e, ti_indexes, TAG_INDEX_);
    while (ti_idx != TAGID_NULL_) {
        TAGID ti_which = pdb_find_first_tag_locked(e, ti_idx, TAG_INDEX_TAG_);
        TAGID ti_key = pdb_find_first_tag_locked(e, ti_idx, TAG_INDEX_KEY_);
        if (ti_which != TAGID_NULL_ && ti_key != TAGID_NULL_ &&
            pdb_read_word_locked(e, ti_which, 0) == tWhich &&
            pdb_read_word_locked(e, ti_key, 0) == tKey) {
            if (out_flags) {
                TAGID ti_fl = pdb_find_first_tag_locked(e, ti_idx, TAG_INDEX_FLAGS_);
                *out_flags = ti_fl != TAGID_NULL_ ? pdb_read_dword_locked(e, ti_fl, 0) : 0u;
            }
            return pdb_find_first_tag_locked(e, ti_idx, TAG_INDEX_BITS_);
        }
        ti_idx = pdb_find_next_tag_locked(e, ti_indexes, ti_idx);
    }
    return TAGID_NULL_;
}

TAGID pdb_search_index_locked(const PdbEntry &e, TAGID ti_bits, ULONGLONG key, DWORD *in_out_rec_idx, DWORD *out_end_idx)
{
    WORD tag = 0;
    size_t hdr = 0, dlen = 0;
    if (!sdb_parse_tag_header(e.data, (size_t)ti_bits, e.data.size(), &tag, &hdr, &dlen))
        return TAGID_NULL_;
    if ((tag & TAG_TYPE_MASK_) != TAG_TYPE_BINARY_ || dlen < sizeof(INDEX_RECORD_))
        return TAGID_NULL_;
    size_t count = dlen / sizeof(INDEX_RECORD_);
    const BYTE *base = e.data.data() + (size_t)ti_bits + hdr;
    /* Trim trailing unused/zero-padded index slots (tiRef == TAGID_NULL_) before binary search */
    while (count > 0) {
        INDEX_RECORD_ tail{};
        memcpy(&tail, base + (count - 1) * sizeof(INDEX_RECORD_), sizeof(tail));
        if (tail.tiRef != TAGID_NULL_) break;
        count--;
    }
    if (count == 0) return TAGID_NULL_;
    /* Lower bound binary search on sorted INDEX_RECORD_ entries */
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        INDEX_RECORD_ rec{};
        memcpy(&rec, base + mid * sizeof(INDEX_RECORD_), sizeof(rec));
        if (rec.ullKey < key) lo = mid + 1;
        else hi = mid;
    }
    if (lo < count) {
        INDEX_RECORD_ rec{};
        memcpy(&rec, base + lo * sizeof(INDEX_RECORD_), sizeof(rec));
        if (rec.ullKey == key && rec.tiRef != TAGID_NULL_) {
            if (in_out_rec_idx) *in_out_rec_idx = (DWORD)lo;
            if (out_end_idx) *out_end_idx = (DWORD)count;
            return rec.tiRef;
        }
    }
    return TAGID_NULL_;
}

/* ---- Tag Name Table ---- */

struct SdbTagNameEntry {
    TAG tag;
    const char16_t *name;
};

static constexpr SdbTagNameEntry k_sdb_tag_names[] = {
    { TAG_INCLUDE_,                u"INCLUDE" },
    { TAG_GENERAL_,                u"GENERAL" },
    { TAG_MATCH_LOGIC_NOT_,        u"MATCH_LOGIC_NOT" },
    { TAG_APPLY_ALL_SHIMS_,        u"APPLY_ALL_SHIMS" },
    { TAG_USE_SERVICE_PACK_FILES_, u"USE_SERVICE_PACK_FILES" },
    { TAG_MITIGATION_OS_,          u"MITIGATION_OS" },
    { TAG_BLOCK_UPGRADE_,          u"BLOCK_UPGRADE" },
    { TAG_MATCH_MODE_,             u"MATCH_MODE" },
    { TAG_INDEX_TAG_,              u"INDEX_TAG" },
    { TAG_INDEX_KEY_,              u"INDEX_KEY" },
    { TAG_SIZE_,                   u"SIZE" },
    { TAG_OFFSET_,                 u"OFFSET" },
    { TAG_CHECKSUM_,               u"CHECKSUM" },
    { TAG_SHIM_TAGID_,             u"SHIM_TAGID" },
    { TAG_PATCH_TAGID_,            u"PATCH_TAGID" },
    { TAG_MODULE_TYPE_,            u"MODULE_TYPE" },
    { TAG_VERDATEHI_,              u"VERDATEHI" },
    { TAG_VERDATELO_,              u"VERDATELO" },
    { TAG_VERFILEOS_,              u"VERFILEOS" },
    { TAG_VERFILETYPE_,            u"VERFILETYPE" },
    { TAG_PE_CHECKSUM_,            u"PE_CHECKSUM" },
    { TAG_PROBLEMSEVERITY_,        u"PROBLEMSEVERITY" },
    { TAG_HTMLHELPID_,             u"HTMLHELPID" },
    { TAG_INDEX_FLAGS_,            u"INDEX_FLAGS" },
    { TAG_DATA_VALUETYPE_,         u"DATA_VALUETYPE" },
    { TAG_DATA_DWORD_,             u"DATA_DWORD" },
    { TAG_OS_PLATFORM_,            u"GUEST_TARGET_PLATFORM" }, /* Win10/11 renamed 0x4023 */
    { TAG_LINKER_VERSION_,         u"LINKER_VERSION" },
    { TAG_LINK_DATE_,              u"LINK_DATE" },
    { TAG_TIME_,                   u"TIME" },
    { TAG_BIN_FILE_VERSION_,       u"BIN_FILE_VERSION" },
    { TAG_BIN_PRODUCT_VERSION_,    u"BIN_PRODUCT_VERSION" },
    { TAG_MODTIME_,                u"MODTIME" },
    { TAG_FLAG_MASK_KERNEL_,       u"FLAG_MASK_KERNEL" },
    { TAG_DATA_QWORD_,             u"DATA_QWORD" },
    { TAG_FLAG_MASK_USER_,         u"FLAG_MASK_USER" },
    { TAG_FLAG_MASK_SHELL_,        u"FLAG_MASK_SHELL" },
    { TAG_FLAG_MASK_FUSION_,       u"FLAG_MASK_FUSION" },
    { TAG_NAME_,                   u"NAME" },
    { TAG_DESCRIPTION_,            u"DESCRIPTION" },
    { TAG_MODULE_,                 u"MODULE" },
    { TAG_API_,                    u"API" },
    { TAG_VENDOR_,                 u"VENDOR" },
    { TAG_APP_NAME_,               u"APP_NAME" },
    { TAG_COMMAND_LINE_,           u"COMMAND_LINE" },
    { TAG_COMPANY_NAME_,           u"COMPANY_NAME" },
    { TAG_DLLFILE_,                u"DLLFILE" },
    { TAG_WILDCARD_NAME_,          u"WILDCARD_NAME" },
    { TAG_PRODUCT_NAME_,           u"PRODUCT_NAME" },
    { TAG_PRODUCT_VERSION_,        u"PRODUCT_VERSION" },
    { TAG_FILE_DESCRIPTION_,       u"FILE_DESCRIPTION" },
    { TAG_FILE_VERSION_,           u"FILE_VERSION" },
    { TAG_ORIGINAL_FILENAME_,      u"ORIGINAL_FILENAME" },
    { TAG_INTERNAL_NAME_,          u"INTERNAL_NAME" },
    { TAG_LEGAL_COPYRIGHT_,        u"LEGAL_COPYRIGHT" },
    { TAG_APPHELP_DETAILS_,        u"APPHELP_DETAILS" },
    { TAG_LINK_URL_,               u"LINK_URL" },
    { TAG_LINK_TEXT_,              u"LINK_TEXT" },
    { TAG_APPHELP_TITLE_,          u"APPHELP_TITLE" },
    { TAG_APPHELP_CONTACT_,        u"APPHELP_CONTACT" },
    { TAG_SXS_MANIFEST_,           u"SXS_MANIFEST" },
    { TAG_DATA_STRING_,            u"DATA_STRING" },
    { TAG_MSI_TRANSFORM_FILE_,     u"MSI_TRANSFORM_FILE" },
    { TAG_LAYER_DISPLAYNAME_,      u"LAYER_DISPLAYNAME" },
    { TAG_COMPILER_VERSION_,       u"COMPILER_VERSION" },
    { TAG_DATABASE_,               u"DATABASE" },
    { TAG_LIBRARY_,                u"LIBRARY" },
    { TAG_INEXCLUDE_,              u"INEXCLUDE" },
    { TAG_SHIM_,                   u"SHIM" },
    { TAG_PATCH_,                  u"PATCH" },
    { TAG_APP_,                    u"APP" },
    { TAG_EXE_,                    u"EXE" },
    { TAG_MATCHING_FILE_,          u"MATCHING_FILE" },
    { TAG_SHIM_REF_,               u"SHIM_REF" },
    { TAG_PATCH_REF_,              u"PATCH_REF" },
    { TAG_LAYER_,                  u"LAYER" },
    { TAG_FILE_,                   u"FILE" },
    { TAG_APPHELP_,                u"APPHELP" },
    { TAG_LINK_,                   u"LINK" },
    { TAG_DATA_,                   u"DATA" },
    { TAG_MSI_TRANSFORM_,          u"MSI_TRANSFORM" },
    { TAG_MSI_TRANSFORM_REF_,      u"MSI_TRANSFORM_REF" },
    { TAG_MSI_PACKAGE_,            u"MSI_PACKAGE" },
    { TAG_FLAG_,                   u"FLAG" },
    { TAG_MSI_CUSTOM_ACTION_,      u"MSI_CUSTOM_ACTION" },
    { TAG_FLAG_REF_,               u"FLAG_REF" },
    { TAG_ACTION_,                 u"ACTION" },
    { TAG_STRINGTABLE_,            u"STRINGTABLE" },
    { TAG_INDEXES_,                u"INDEXES" },
    { TAG_INDEX_,                  u"INDEX" },
    { TAG_STRINGTABLE_ITEM_,       u"STRINGTABLE_ITEM" },
    { TAG_PATCH_BITS_,             u"PATCH_BITS" },
    { TAG_FILE_BITS_,              u"FILE_BITS" },
    { TAG_EXE_ID_,                 u"EXE_ID" },
    { TAG_DATA_BITS_,              u"DATA_BITS" },
    { TAG_MSI_PACKAGE_ID_,         u"MSI_PACKAGE_ID" },
    { TAG_DATABASE_ID_,            u"DATABASE_ID" },
    { TAG_FIX_ID_,                 u"FIX_ID" },
    { TAG_APP_ID_,                 u"APP_ID" },
    { TAG_INDEX_BITS_,             u"INDEX_BITS" },
};
static constexpr size_t k_sdb_tag_count = sizeof(k_sdb_tag_names) / sizeof(k_sdb_tag_names[0]);
static constexpr char16_t k_sdb_invalid_tag[] = u"InvalidTag";

static size_t sdb_tag_index(TAG tag)
{
    for (size_t i = 0; i < k_sdb_tag_count; i++)
        if (k_sdb_tag_names[i].tag == tag) return i;
    return k_sdb_tag_count;
}

const WCHAR *sdb_tag_to_wstr(TAG tag)
{
    size_t idx = sdb_tag_index(tag);
    return (const WCHAR *)(idx < k_sdb_tag_count ? k_sdb_tag_names[idx].name : k_sdb_invalid_tag);
}

/* Lazy <2 GiB mirror of all SDB tag names for non-LAA i386 SdbTagToString callers. */
struct SdbTagGuestSlab {
    uint32_t off[k_sdb_tag_count + 1];
    WCHAR chars[1];
};
static SdbTagGuestSlab *g_sdb_tag_slab = nullptr;

static const WCHAR *sdb_tag_to_guest_wstr(TAG tag)
{
    SdbTagGuestSlab *slab = __atomic_load_n(&g_sdb_tag_slab, __ATOMIC_ACQUIRE);
    if (!slab) {
        size_t total_w = 0;
        for (size_t i = 0; i < k_sdb_tag_count; i++)
            total_w += std::char_traits<char16_t>::length(k_sdb_tag_names[i].name) + 1u;
        total_w += (sizeof(k_sdb_invalid_tag) / sizeof(char16_t));
        size_t bytes = offsetof(SdbTagGuestSlab, chars) + total_w * sizeof(WCHAR);
        auto *p = static_cast<SdbTagGuestSlab *>(tt_heap_alloc(bytes, false));
        if (!p) return nullptr;
        size_t cur = 0;
        for (size_t i = 0; i <= k_sdb_tag_count; i++) {
            const char16_t *s = i < k_sdb_tag_count ? k_sdb_tag_names[i].name : k_sdb_invalid_tag;
            size_t len = std::char_traits<char16_t>::length(s) + 1u;
            p->off[i] = (uint32_t)cur;
            memcpy(p->chars + cur, s, len * sizeof(WCHAR));
            cur += len;
        }
        SdbTagGuestSlab *exp = nullptr;
        if (!__atomic_compare_exchange_n(&g_sdb_tag_slab, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            tt_heap_free(p);
            slab = exp;
        } else {
            slab = p;
        }
    }
    return slab->chars + slab->off[sdb_tag_index(tag)];
}

/* ---- File Attribute Extraction (real file + PE header inspection) ---- */

DWORD detect_file_image_type_from_bytes(const std::vector<BYTE> &buf)
{
    /* Returns Windows SDB module type: 0 = unknown, 1 = DOS, 2 = NE/Win16, 3 = PE32, 4 = PE64 */
    if (buf.size() < 64 || tt_pe_rd16(buf.data()) != 0x5A4Du) return 0;
    uint16_t machine = 0;
    if (tt_pe_parse_coff(buf.data(), buf.size(), nullptr, &machine))
        return (machine == 0x8664u) ? 4u : 3u;
    DWORD lfanew = tt_pe_rd32(buf.data() + 60);
    size_t ne_end = 0;
    if (!tt::checked_add((size_t)lfanew, (size_t)24, &ne_end) || ne_end > buf.size())
        return 1; /* DOS stub only */
    if (tt_pe_rd16(buf.data() + lfanew) == 0x454Eu /* NE */) return 2;
    return 1;
}

bool read_file_head(const std::u16string &path, std::vector<BYTE> &out, int64_t *out_total_size)
{
    typedef HANDLE (WINAPI *create_file_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *get_size_ex_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    auto fn_create = (create_file_t)TT_BL_CACHED("kernel32", "CreateFileW");
    auto fn_size = (get_size_ex_t)TT_BL_CACHED("kernel32", "GetFileSizeEx");
    auto fn_close = (close_handle_t)TT_BL_CACHED("kernel32", "CloseHandle");
    if (!fn_create || !fn_size || !fn_close) return false;
    HANDLE hf = fn_create((const WCHAR *)path.c_str(), 0x80000000u, 3u, nullptr, 3u, 0x80u, nullptr);
    if (!hf || hf == INVALID_HANDLE_VALUE) return false;
    int64_t fsz = 0;
    if (!fn_size(hf, &fsz) || fsz < 0) {
        fn_close(hf);
        return false;
    }
    if (out_total_size) *out_total_size = fsz;
    size_t to_read = (size_t)std::min<int64_t>(fsz, 65536);
    out.resize(to_read);
    DWORD got = 0;
    if (to_read > 0 && !tt_file_read_host(hf, out.data(), (DWORD)to_read, &got, nullptr)) {
        fn_close(hf);
        return false;
    }
    out.resize(got);
    fn_close(hf);
    return true;
}

} /* anonymous namespace */

/* ==================================================================
 *  SDB Database Open / Create / Close
 * ================================================================== */

static WINAPI PDB tt_SdbOpenDatabase(LPCWSTR path, DWORD type)
{
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string raw_path;
    if (!read_wstr(path, raw_path)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    if (raw_path.empty()) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return nullptr; }
    /* Win11 26100: SdbOpenDatabase treats any PATH_TYPE != NT_PATH as DOS_PATH and preserves GLE across NtCreateFile */
    std::u16string open_path = normalize_sdb_path(raw_path, type);
    if (open_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }

    DWORD saved_gle = tt_get_last_error();
    std::vector<BYTE> data;
    if (!pdb_read_file_from_disk(open_path, data))
        return nullptr;
    if (!sdb_validate_database(data)) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }

    PdbEntry entry;
    entry.path = std::move(open_path);
    entry.data = std::move(data);
    entry.for_write = false;
    PDB pdb = pdb_register(std::move(entry));
    if (!pdb) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return nullptr; }
    tt_set_last_error(saved_gle);
    TT_TRACE("apphelp: SdbOpenDatabase -> %p\n", pdb);
    return pdb;
}

static WINAPI PDB tt_SdbCreateDatabase(LPCWSTR path, DWORD type)
{
    if (!path) {
        /* Win11 26100: NULL path creates an in-memory SDB v3.0 handle without modifying GLE */
        DWORD hdr[3] = { 3u, 0u, SDB_MAGIC_ };
        PdbEntry entry;
        entry.data.resize(sizeof(hdr));
        memcpy(entry.data.data(), hdr, sizeof(hdr));
        entry.for_write = true;
        return pdb_register(std::move(entry));
    }
    std::u16string raw_path;
    if (!read_wstr(path, raw_path)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    if (raw_path.empty() || (type != SDB_PATH_DOS_ && type != SDB_PATH_NT_)) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return nullptr;
    }
    std::u16string open_path = normalize_sdb_path(raw_path, type);
    if (open_path.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return nullptr; }

    DWORD hdr[3] = { 3u, 0u, SDB_MAGIC_ };
    std::vector<BYTE> data(sizeof(hdr));
    memcpy(data.data(), hdr, sizeof(hdr));
    if (!pdb_write_file_to_disk(open_path, data)) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return nullptr;
    }

    PdbEntry entry;
    entry.path = std::move(open_path);
    entry.data = std::move(data);
    entry.for_write = true;
    PDB pdb = pdb_register(std::move(entry));
    if (!pdb) { tt_set_last_error(8); return nullptr; }
    TT_TRACE("apphelp: SdbCreateDatabase -> %p\n", pdb);
    return pdb;
}

static WINAPI void tt_SdbCloseDatabase(PDB pdb)
{
    if (!pdb) return;
    pthread_mutex_lock(&pdb_lock);
    pdb_handles.erase((uintptr_t)pdb);
    pthread_mutex_unlock(&pdb_lock);
    TT_TRACE("apphelp: SdbCloseDatabase(%p)\n", pdb);
}

static WINAPI BOOL tt_SdbCommitIndexes(PDB pdb)
{
    if (!pdb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it == pdb_handles.end() || !it->second.for_write) {
        pthread_mutex_unlock(&pdb_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    PdbEntry &e = it->second;
    for (auto &ix : e.write_indexes) {
        std::sort(ix.records.begin(), ix.records.end(),
                  [](const INDEX_RECORD_ &a, const INDEX_RECORD_ &b) {
                      if (a.ullKey != b.ullKey) return a.ullKey < b.ullKey;
                      return a.tiRef < b.tiRef;
                  });
        size_t max_bytes = 0;
        if (ix.bits_data_off && !__builtin_mul_overflow((size_t)ix.dwEntries, sizeof(INDEX_RECORD_), &max_bytes) &&
            ix.bits_data_off <= e.data.size() && max_bytes <= e.data.size() - ix.bits_data_off) {
            memset(e.data.data() + ix.bits_data_off, 0, max_bytes);
            size_t count = std::min<size_t>(ix.records.size(), ix.dwEntries);
            for (size_t i = 0; i < count; i++) {
                memcpy(e.data.data() + ix.bits_data_off + i * sizeof(INDEX_RECORD_),
                       &ix.records[i], sizeof(INDEX_RECORD_));
            }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return TRUE;
}

static WINAPI void tt_SdbCloseDatabaseWrite(PDB pdb)
{
    if (!pdb) return;
    tt_SdbCommitIndexes(pdb);

    std::u16string path;
    std::vector<BYTE> data;
    bool found = false;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it != pdb_handles.end()) {
        PdbEntry &e = it->second;
        /* Close any unclosed list tags cleanly */
        while (!e.open_lists.empty()) {
            size_t list_off = e.open_lists.back();
            e.open_lists.pop_back();
            if (list_off <= e.data.size() && e.data.size() - list_off >= 6) {
                DWORD sz = (DWORD)(e.data.size() - list_off - 6);
                memcpy(e.data.data() + list_off + 2, &sz, sizeof(DWORD));
            }
        }
        /* Append TAG_STRINGTABLE atomically if any strings were interned */
        if (!e.strtab_bytes.empty()) {
            size_t saved = e.data.size();
            WORD tag_st = TAG_STRINGTABLE_;
            DWORD st_sz = (DWORD)e.strtab_bytes.size();
            if (!(pdb_append_bytes(e, &tag_st, 2) &&
                  pdb_append_bytes(e, &st_sz, 4) &&
                  pdb_append_bytes(e, e.strtab_bytes.data(), e.strtab_bytes.size()))) {
                e.data.resize(saved);
            }
        }
        path = e.path;
        data = std::move(e.data);
        found = e.for_write;
        pdb_handles.erase(it);
    }
    pthread_mutex_unlock(&pdb_lock);

    if (found && !path.empty()) {
        pdb_write_file_to_disk(path, data);
    }
    TT_TRACE("apphelp: SdbCloseDatabaseWrite(%p)\n", pdb);
}

/* ==================================================================
 *  SDB Tag Reading & Traversal
 * ================================================================== */

static WINAPI TAGID tt_SdbGetFirstChild(PDB pdb, TAGID parent)
{
    if (!pdb) return TAGID_NULL_;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = (it != pdb_handles.end()) ? pdb_get_first_child_locked(it->second, parent) : TAGID_NULL_;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI TAGID tt_SdbGetNextChild(PDB pdb, TAGID parent, TAGID prev)
{
    if (!pdb) return TAGID_NULL_;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = (it != pdb_handles.end()) ? pdb_get_next_child_locked(it->second, parent, prev) : TAGID_NULL_;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI TAG tt_SdbGetTagFromTagID(PDB pdb, TAGID ti)
{
    if (!pdb) return TAG_NULL_;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAG res = (it != pdb_handles.end()) ? pdb_get_tag_locked(it->second, ti) : TAG_NULL_;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI DWORD tt_SdbGetTagDataSize(PDB pdb, TAGID ti)
{
    if (!pdb) {
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return 0;
    }
    if (ti < SDB_HEADER_SIZE_) return 0;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    DWORD res = 0;
    if (it != pdb_handles.end()) {
        WORD tag = 0;
        size_t hdr = 0, dlen = 0;
        if (sdb_parse_tag_header(it->second.data, (size_t)ti, it->second.data.size(), &tag, &hdr, &dlen))
            res = (DWORD)dlen;
    }
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI TAGID tt_SdbFindFirstTag(PDB pdb, TAGID parent, TAG tag)
{
    if (!pdb) return TAGID_NULL_;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = (it != pdb_handles.end()) ? pdb_find_first_tag_locked(it->second, parent, tag) : TAGID_NULL_;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI TAGID tt_SdbFindNextTag(PDB pdb, TAGID parent, TAGID prev)
{
    if (!pdb) return TAGID_NULL_;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = (it != pdb_handles.end()) ? pdb_find_next_tag_locked(it->second, parent, prev) : TAGID_NULL_;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI TAGID tt_SdbFindFirstNamedTag(PDB pdb, TAGID parent, TAG find_tag, TAG name_tag, LPCWSTR name)
{
    if (!pdb || !name) return TAGID_NULL_;
    std::u16string want;
    if (!read_wstr(name, want)) { tt_set_last_error(ERROR_NOACCESS); return TAGID_NULL_; }
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = (it != pdb_handles.end())
        ? pdb_find_first_named_tag_locked(it->second, parent, find_tag, name_tag, want)
        : TAGID_NULL_;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI BYTE tt_SdbReadBYTETag(PDB pdb, TAGID ti, BYTE def_val)
{
    if (!pdb) return def_val;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    BYTE res = (it != pdb_handles.end()) ? pdb_read_byte_locked(it->second, ti, def_val) : def_val;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI WORD tt_SdbReadWORDTag(PDB pdb, TAGID ti, WORD def_val)
{
    if (!pdb) return def_val;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    WORD res = (it != pdb_handles.end()) ? pdb_read_word_locked(it->second, ti, def_val) : def_val;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI DWORD tt_SdbReadDWORDTag(PDB pdb, TAGID ti, DWORD def_val)
{
    if (!pdb) return def_val;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    DWORD res = (it != pdb_handles.end()) ? pdb_read_dword_locked(it->second, ti, def_val) : def_val;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI ULONGLONG tt_SdbReadQWORDTag(PDB pdb, TAGID ti, ULONGLONG def_val)
{
    if (!pdb) return def_val;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    ULONGLONG res = (it != pdb_handles.end()) ? pdb_read_qword_locked(it->second, ti, def_val) : def_val;
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI BOOL tt_SdbReadBinaryTag(PDB pdb, TAGID ti, BYTE *buf, DWORD buf_size)
{
    if (!pdb) return FALSE;
    tt::TryBuf tmp;
    bool ok = false;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it != pdb_handles.end()) {
        const PdbEntry &e = it->second;
        WORD tag = 0;
        size_t hdr = 0, dlen = 0;
        if (ti >= SDB_HEADER_SIZE_ && (size_t)ti < e.data.size() &&
            sdb_parse_tag_header(e.data, (size_t)ti, e.data.size(), &tag, &hdr, &dlen) &&
            (tag & TAG_TYPE_MASK_) == TAG_TYPE_BINARY_ && dlen <= buf_size) {
            if (dlen == 0) {
                ok = true;
            } else if (buf && tmp.append(e.data.data() + (size_t)ti + hdr, dlen)) {
                ok = true;
            }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    if (!ok) return FALSE;
    if (tmp.size() > 0 && !tt_poke_copy(buf, tmp.data(), tmp.size())) return FALSE;
    return TRUE;
}

static WINAPI void *tt_SdbGetBinaryTagData(PDB pdb, TAGID ti)
{
    if (!pdb || ti < SDB_HEADER_SIZE_) return nullptr;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    void *res = nullptr;
    if (it != pdb_handles.end()) {
        WORD tag = 0;
        size_t hdr = 0, dlen = 0;
        if (sdb_parse_tag_header(it->second.data, (size_t)ti, it->second.data.size(), &tag, &hdr, &dlen) &&
            (tag & TAG_TYPE_MASK_) == TAG_TYPE_BINARY_) {
            res = it->second.data.data() + (size_t)ti + hdr;
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI LPWSTR tt_SdbGetStringTagPtr(PDB pdb, TAGID ti)
{
    if (!pdb) return nullptr;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    const WCHAR *res = (it != pdb_handles.end()) ? pdb_get_string_ptr_locked(it->second, ti) : nullptr;
    pthread_mutex_unlock(&pdb_lock);
    return (LPWSTR)res;
}

static WINAPI BOOL tt_SdbReadStringTag(PDB pdb, TAGID ti, LPWSTR buf, DWORD buf_chars)
{
    if (!pdb || !buf || buf_chars == 0) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    std::u16string val;
    bool found = false;
    if (it != pdb_handles.end()) {
        size_t n = 0;
        const WCHAR *ptr = pdb_get_string_ptr_locked(it->second, ti, &n);
        if (ptr) {
            val = u16_copy_unaligned(ptr, n);
            found = true;
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    if (!found) return FALSE;
    size_t need = (val.size() + 1) * sizeof(WCHAR);
    if (val.size() + 1 > (size_t)buf_chars) {
        tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!val.empty()) memcpy(buf, val.data(), val.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(buf + val.size(), &nul, sizeof(WCHAR));
    return TRUE;
}

/* ==================================================================
 *  SDB Tag Writing & Indexing
 * ================================================================== */

static WINAPI BOOL tt_SdbDeclareIndex(PDB pdb, TAG tWhich, TAG tKey, DWORD dwEntries, BOOL bUniqueKey, INDEXID *piiIndex)
{
    if (!pdb || !piiIndex || dwEntries == 0 || dwEntries > UINT32_MAX / sizeof(INDEX_RECORD_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(piiIndex, sizeof(INDEXID))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it == pdb_handles.end() || !it->second.for_write || it->second.indexes_header_written ||
        it->second.data.size() > SDB_HEADER_SIZE_ || !it->second.open_lists.empty()) {
        pthread_mutex_unlock(&pdb_lock);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WriteIndexEntry ix;
    ix.id = (INDEXID)(it->second.write_indexes.size() + 1u);
    ix.tWhich = tWhich;
    ix.tKey = tKey;
    ix.dwEntries = dwEntries;
    ix.bUniqueKey = bUniqueKey;
    if (!tt::try_vec_grow(it->second.write_indexes, it->second.write_indexes.size() + 1)) {
        pthread_mutex_unlock(&pdb_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    it->second.write_indexes.push_back(std::move(ix));
    INDEXID id = it->second.write_indexes.back().id;
    pthread_mutex_unlock(&pdb_lock);
    store_u32(piiIndex, id);
    return TRUE;
}

static WINAPI BOOL tt_SdbStartIndexing(PDB pdb, INDEXID iiIndex)
{
    if (!pdb || iiIndex == INDEXID_NULL_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        for (auto &ix : it->second.write_indexes) {
            if (ix.id == iiIndex) { ix.active = true; ok = true; break; }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbStopIndexing(PDB pdb, INDEXID iiIndex)
{
    if (!pdb || iiIndex == INDEXID_NULL_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write) {
        for (auto &ix : it->second.write_indexes) {
            if (ix.id == iiIndex) { ix.active = false; ok = true; break; }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI TAGID tt_SdbBeginWriteListTag(PDB pdb, TAG tag)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_LIST_) return TAGID_NULL_;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = TAGID_NULL_;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        PdbEntry &e = it->second;
        size_t off = e.data.size();
        DWORD zero_sz = 0;
        if (tt::try_vec_grow(e.open_lists, e.open_lists.size() + 1) &&
            pdb_append_bytes(e, &tag, 2) && pdb_append_bytes(e, &zero_sz, 4)) {
            e.open_lists.push_back(off);
            res = (TAGID)off;
        } else {
            e.data.resize(off);
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return res;
}

static WINAPI BOOL tt_SdbEndWriteListTag(PDB pdb, TAGID tiList)
{
    if (!pdb || tiList == TAGID_NULL_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write) {
        PdbEntry &e = it->second;
        if (!e.open_lists.empty() && e.open_lists.back() == (size_t)tiList && (size_t)tiList + 6 <= e.data.size()) {
            DWORD sz = (DWORD)(e.data.size() - (size_t)tiList - 6);
            memcpy(e.data.data() + (size_t)tiList + 2, &sz, sizeof(DWORD));
            e.open_lists.pop_back();
            ok = true;
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteNULLTag(PDB pdb, TAG tag)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_NULL_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        ok = pdb_append_bytes(it->second, &tag, 2);
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteBYTETag(PDB pdb, TAG tag, BYTE val)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_BYTE_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        size_t saved = it->second.data.size();
        ok = pdb_append_bytes(it->second, &tag, 2) && pdb_append_bytes(it->second, &val, 1);
        if (!ok) it->second.data.resize(saved);
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteWORDTag(PDB pdb, TAG tag, WORD val)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_WORD_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        size_t saved = it->second.data.size();
        ok = pdb_append_bytes(it->second, &tag, 2) && pdb_append_bytes(it->second, &val, 2);
        if (!ok) it->second.data.resize(saved);
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteDWORDTag(PDB pdb, TAG tag, DWORD val)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_DWORD_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        size_t saved = it->second.data.size();
        ok = pdb_append_bytes(it->second, &tag, 2) && pdb_append_bytes(it->second, &val, 4);
        if (!ok) it->second.data.resize(saved);
        else pdb_maybe_index_tag_locked(it->second, tag, (ULONGLONG)val);
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteQWORDTag(PDB pdb, TAG tag, ULONGLONG val)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_QWORD_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        size_t saved = it->second.data.size();
        ok = pdb_append_bytes(it->second, &tag, 2) && pdb_append_bytes(it->second, &val, 8);
        if (!ok) it->second.data.resize(saved);
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteBinaryTag(PDB pdb, TAG tag, const BYTE *data, DWORD size)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_BINARY_) return FALSE;
    BYTE *snap = nullptr;
    if (size > 0) {
        if (!data || !tt_mem_readable(data, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        snap = (BYTE *)malloc(size);
        if (!snap) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(snap, data, size)) {
            free(snap);
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        size_t saved = it->second.data.size();
        ok = pdb_append_bytes(it->second, &tag, 2) &&
             pdb_append_bytes(it->second, &size, 4) &&
             (size == 0 || pdb_append_bytes(it->second, snap, size));
        if (!ok) it->second.data.resize(saved);
    }
    pthread_mutex_unlock(&pdb_lock);
    free(snap);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteBinaryTagFromFile(PDB pdb, TAG tag, LPCWSTR path)
{
    if (!pdb || !path || (tag & TAG_TYPE_MASK_) != TAG_TYPE_BINARY_) return FALSE;
    std::u16string fpath;
    if (!read_wstr(path, fpath) || fpath.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    typedef HANDLE (WINAPI *create_file_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *get_size_ex_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    auto fn_create = (create_file_t)TT_BL_CACHED("kernel32", "CreateFileW");
    auto fn_size = (get_size_ex_t)TT_BL_CACHED("kernel32", "GetFileSizeEx");
    auto fn_close = (close_handle_t)TT_BL_CACHED("kernel32", "CloseHandle");
    if (!fn_create || !fn_size || !fn_close) return FALSE;
    HANDLE hf = fn_create((const WCHAR *)fpath.c_str(), 0x80000000u, 3u, nullptr, 3u, 0x80u, nullptr);
    if (!hf || hf == INVALID_HANDLE_VALUE) return FALSE;
    int64_t fsz = 0;
    if (!fn_size(hf, &fsz) || fsz < 0 || (uint64_t)fsz > UINT32_MAX || (uint64_t)fsz > SIZE_MAX) {
        fn_close(hf);
        return FALSE;
    }
    BYTE *buf = fsz ? (BYTE *)malloc((size_t)fsz) : nullptr;
    if (fsz && !buf) {
        fn_close(hf);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    size_t pos = 0;
    while (pos < (size_t)fsz) {
        DWORD chunk = (DWORD)std::min<size_t>((size_t)fsz - pos, 65536u);
        DWORD got = 0;
        if (!tt_file_read_host(hf, buf + pos, chunk, &got, nullptr) || got == 0) break;
        pos += got;
    }
    fn_close(hf);
    if (pos != (size_t)fsz) { free(buf); return FALSE; }
    BOOL ok = tt_SdbWriteBinaryTag(pdb, tag, buf, (DWORD)fsz);
    free(buf);
    return ok;
}

static WINAPI BOOL tt_SdbWriteStringRefTag(PDB pdb, TAG tag, TAGID tiRef)
{
    if (!pdb || (tag & TAG_TYPE_MASK_) != TAG_TYPE_STRINGREF_) return FALSE;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        size_t saved = it->second.data.size();
        ok = pdb_append_bytes(it->second, &tag, 2) && pdb_append_bytes(it->second, &tiRef, 4);
        if (!ok) it->second.data.resize(saved);
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteStringTagDirect(PDB pdb, TAG tag, LPCWSTR str)
{
    if (!pdb || !str) return FALSE;
    if ((tag & TAG_TYPE_MASK_) != TAG_TYPE_STRING_) return FALSE;
    std::u16string s;
    if (!read_wstr(str, s)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD byte_len = (DWORD)((s.size() + 1) * sizeof(WCHAR));
    WCHAR nul = 0;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        size_t saved = it->second.data.size();
        ok = pdb_append_bytes(it->second, &tag, 2) &&
             pdb_append_bytes(it->second, &byte_len, 4) &&
             (s.empty() || pdb_append_bytes(it->second, s.data(), s.size() * sizeof(WCHAR))) &&
             pdb_append_bytes(it->second, &nul, sizeof(WCHAR));
        if (!ok) it->second.data.resize(saved);
        else pdb_maybe_index_tag_locked(it->second, tag, make_index_key_u16(s));
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbWriteStringTag(PDB pdb, TAG tag, LPCWSTR str)
{
    if (!pdb || !str) return FALSE;
    WORD ttype = tag & TAG_TYPE_MASK_;
    if (ttype == TAG_TYPE_STRING_) return tt_SdbWriteStringTagDirect(pdb, tag, str);
    if (ttype != TAG_TYPE_STRINGREF_) return FALSE;
    std::u16string s;
    if (!read_wstr(str, s)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    if (it != pdb_handles.end() && it->second.for_write && pdb_flush_indexes_header_locked(it->second)) {
        PdbEntry &e = it->second;
        TAGID ref = 0;
        size_t saved = e.data.size();
        if (pdb_intern_string_locked(e, s, &ref)) {
            ok = pdb_append_bytes(e, &tag, 2) && pdb_append_bytes(e, &ref, 4);
            if (!ok) e.data.resize(saved);
            else pdb_maybe_index_tag_locked(e, tag, make_index_key_u16(s));
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return ok ? TRUE : FALSE;
}

/* ==================================================================
 *  SDB Indexed Lookups
 * ================================================================== */

static WINAPI ULONGLONG tt_SdbMakeIndexKeyFromString(LPCWSTR str)
{
    if (!str) return 0;
    std::u16string s;
    if (!read_wstr(str, s)) return 0;
    return make_index_key_u16(s);
}

static WINAPI TAGID tt_SdbGetIndex(PDB pdb, TAG tWhich, TAG tKey, DWORD *pdwFlags)
{
    if (!pdb) return TAGID_NULL_;
    if (pdwFlags && !tt_mem_writable(pdwFlags, sizeof(DWORD))) return TAGID_NULL_;
    DWORD flags = 0;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = (it != pdb_handles.end()) ? pdb_find_index_bits_locked(it->second, tWhich, tKey, &flags) : TAGID_NULL_;
    pthread_mutex_unlock(&pdb_lock);
    if (pdwFlags) store_u32(pdwFlags, flags);
    return res;
}

static WINAPI TAGID tt_SdbFindFirstDWORDIndexedTag(PDB pdb, TAG tWhich, TAG tKey, DWORD dwName, FIND_INFO_ *pFindInfo)
{
    if (!pdb || !pFindInfo || !tt_mem_writable(pFindInfo, sizeof(FIND_INFO_))) return TAGID_NULL_;
    FIND_INFO_ fi{};
    fi.ullKey = (ULONGLONG)dwName;
    fi.dwName = dwName;

    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = TAGID_NULL_;
    if (it != pdb_handles.end()) {
        PdbEntry &e = it->second;
        DWORD fl = 0;
        TAGID ti_bits = pdb_find_index_bits_locked(e, tWhich, tKey, &fl);
        fi.tiIndex = ti_bits;
        fi.dwFlags = fl;
        if (ti_bits != TAGID_NULL_) {
            res = pdb_search_index_locked(e, ti_bits, fi.ullKey, &fi.dwIndexRec, &fi.tiEndIndex);
            fi.tiCurrent = res;
        } else {
            /* Fallback linear scan under TAG_DATABASE */
            fi.bUnindexed = TRUE;
            TAGID db = pdb_find_first_tag_locked(e, TAGID_ROOT_, TAG_DATABASE_);
            TAGID cur = pdb_find_first_tag_locked(e, db != TAGID_NULL_ ? db : TAGID_ROOT_, tWhich);
            while (cur != TAGID_NULL_) {
                TAGID kt = pdb_find_first_tag_locked(e, cur, tKey);
                if (kt != TAGID_NULL_ && pdb_read_dword_locked(e, kt, ~dwName) == dwName) {
                    res = cur;
                    fi.tiCurrent = cur;
                    fi.tiIndex = db != TAGID_NULL_ ? db : TAGID_ROOT_;
                    fi.tiEndIndex = (TAGID)tKey;
                    break;
                }
                cur = pdb_find_next_tag_locked(e, db != TAGID_NULL_ ? db : TAGID_ROOT_, cur);
            }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    memcpy(pFindInfo, &fi, sizeof(FIND_INFO_));
    return res;
}

static WINAPI TAGID tt_SdbFindNextDWORDIndexedTag(PDB pdb, FIND_INFO_ *pFindInfo)
{
    if (!pdb || !pFindInfo || !tt_mem_writable(pFindInfo, sizeof(FIND_INFO_))) return TAGID_NULL_;
    FIND_INFO_ fi{};
    memcpy(&fi, pFindInfo, sizeof(FIND_INFO_));
    TAGID res = TAGID_NULL_;

    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it != pdb_handles.end()) {
        PdbEntry &e = it->second;
        if (!fi.bUnindexed && fi.tiIndex != TAGID_NULL_) {
            WORD tag = 0;
            size_t hdr = 0, dlen = 0;
            if (sdb_parse_tag_header(e.data, (size_t)fi.tiIndex, e.data.size(), &tag, &hdr, &dlen) &&
                (tag & TAG_TYPE_MASK_) == TAG_TYPE_BINARY_) {
                size_t count = dlen / sizeof(INDEX_RECORD_);
                if (fi.dwIndexRec != 0xFFFFFFFFu && (size_t)fi.dwIndexRec + 1u < count) {
                    size_t next_rec = (size_t)fi.dwIndexRec + 1u;
                    INDEX_RECORD_ rec{};
                    memcpy(&rec, e.data.data() + (size_t)fi.tiIndex + hdr + next_rec * sizeof(INDEX_RECORD_), sizeof(rec));
                    if (rec.ullKey == fi.ullKey && rec.tiRef != TAGID_NULL_) {
                        fi.dwIndexRec = (DWORD)next_rec;
                        fi.tiCurrent = rec.tiRef;
                        res = rec.tiRef;
                    }
                }
            }
        } else if (fi.bUnindexed && fi.tiCurrent != TAGID_NULL_) {
            TAG tKey = (TAG)fi.tiEndIndex;
            TAGID cur = pdb_find_next_tag_locked(e, fi.tiIndex, fi.tiCurrent);
            while (cur != TAGID_NULL_) {
                TAGID kt = pdb_find_first_tag_locked(e, cur, tKey);
                if (kt != TAGID_NULL_ && pdb_read_dword_locked(e, kt, ~fi.dwName) == fi.dwName) {
                    fi.tiCurrent = cur;
                    res = cur;
                    break;
                }
                cur = pdb_find_next_tag_locked(e, fi.tiIndex, cur);
            }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    memcpy(pFindInfo, &fi, sizeof(FIND_INFO_));
    return res;
}

static WINAPI TAGID tt_SdbFindFirstStringIndexedTag(PDB pdb, TAG tWhich, TAG tKey, LPCWSTR szName, FIND_INFO_ *pFindInfo)
{
    if (!pdb || !szName || !pFindInfo || !tt_mem_writable(pFindInfo, sizeof(FIND_INFO_))) return TAGID_NULL_;
    std::u16string want;
    if (!read_wstr(szName, want)) { tt_set_last_error(ERROR_NOACCESS); return TAGID_NULL_; }

    FIND_INFO_ fi{};
    fi.ullKey = make_index_key_u16(want);
    fi.szName = szName;

    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    TAGID res = TAGID_NULL_;
    if (it != pdb_handles.end()) {
        PdbEntry &e = it->second;
        DWORD fl = 0;
        TAGID ti_bits = pdb_find_index_bits_locked(e, tWhich, tKey, &fl);
        fi.tiIndex = ti_bits;
        fi.dwFlags = fl;
        if (ti_bits != TAGID_NULL_) {
            DWORD rec_idx = 0, end_idx = 0;
            TAGID cand = pdb_search_index_locked(e, ti_bits, fi.ullKey, &rec_idx, &end_idx);
            if (cand != TAGID_NULL_) {
                /* Verify full case-insensitive string match (index key is only first 8 chars) */
                WORD btag = 0;
                size_t bhdr = 0, bdlen = 0;
                if (sdb_parse_tag_header(e.data, (size_t)ti_bits, e.data.size(), &btag, &bhdr, &bdlen) &&
                    (btag & TAG_TYPE_MASK_) == TAG_TYPE_BINARY_) {
                    const BYTE *base = e.data.data() + (size_t)ti_bits + bhdr;
                    size_t count = bdlen / sizeof(INDEX_RECORD_);
                    for (size_t r = rec_idx; r < count; r++) {
                        INDEX_RECORD_ rec{};
                        memcpy(&rec, base + r * sizeof(INDEX_RECORD_), sizeof(rec));
                        if (rec.tiRef == TAGID_NULL_ || rec.ullKey != fi.ullKey) break;
                        TAGID kt = pdb_find_first_tag_locked(e, rec.tiRef, tKey);
                        size_t nlen = 0;
                        const WCHAR *ns = kt != TAGID_NULL_ ? pdb_get_string_ptr_locked(e, kt, &nlen) : nullptr;
                        if (ns && u16_ascii_ieq(u16_copy_unaligned(ns, nlen), want)) {
                            fi.dwIndexRec = (DWORD)r;
                            fi.tiEndIndex = (DWORD)tKey;
                            fi.tiCurrent = rec.tiRef;
                            res = rec.tiRef;
                            break;
                        }
                    }
                }
            }
        } else {
            fi.bUnindexed = TRUE;
            TAGID db = pdb_find_first_tag_locked(e, TAGID_ROOT_, TAG_DATABASE_);
            TAGID parent = db != TAGID_NULL_ ? db : TAGID_ROOT_;
            res = pdb_find_first_named_tag_locked(e, parent, tWhich, tKey, want);
            fi.tiIndex = parent;
            fi.tiEndIndex = (DWORD)tKey;
            fi.tiCurrent = res;
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    memcpy(pFindInfo, &fi, sizeof(FIND_INFO_));
    return res;
}

static WINAPI TAGID tt_SdbFindNextStringIndexedTag(PDB pdb, FIND_INFO_ *pFindInfo)
{
    if (!pdb || !pFindInfo || !tt_mem_writable(pFindInfo, sizeof(FIND_INFO_))) return TAGID_NULL_;
    FIND_INFO_ fi{};
    memcpy(&fi, pFindInfo, sizeof(FIND_INFO_));
    if (!fi.szName) return TAGID_NULL_;
    std::u16string want;
    if (!read_wstr(fi.szName, want)) return TAGID_NULL_;
    TAG tKey = (TAG)fi.tiEndIndex;
    TAGID res = TAGID_NULL_;

    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it != pdb_handles.end()) {
        PdbEntry &e = it->second;
        if (!fi.bUnindexed && fi.tiIndex != TAGID_NULL_) {
            WORD btag = 0;
            size_t bhdr = 0, bdlen = 0;
            if (fi.dwIndexRec != 0xFFFFFFFFu &&
                sdb_parse_tag_header(e.data, (size_t)fi.tiIndex, e.data.size(), &btag, &bhdr, &bdlen) &&
                (btag & TAG_TYPE_MASK_) == TAG_TYPE_BINARY_) {
                const BYTE *base = e.data.data() + (size_t)fi.tiIndex + bhdr;
                size_t count = bdlen / sizeof(INDEX_RECORD_);
                for (size_t r = (size_t)fi.dwIndexRec + 1u; r < count; r++) {
                    INDEX_RECORD_ rec{};
                    memcpy(&rec, base + r * sizeof(INDEX_RECORD_), sizeof(rec));
                    if (rec.tiRef == TAGID_NULL_ || rec.ullKey != fi.ullKey) break;
                    TAGID kt = pdb_find_first_tag_locked(e, rec.tiRef, tKey);
                    size_t nlen = 0;
                    const WCHAR *ns = kt != TAGID_NULL_ ? pdb_get_string_ptr_locked(e, kt, &nlen) : nullptr;
                    if (ns && u16_ascii_ieq(u16_copy_unaligned(ns, nlen), want)) {
                        fi.dwIndexRec = (DWORD)r;
                        fi.tiCurrent = rec.tiRef;
                        res = rec.tiRef;
                        break;
                    }
                }
            }
        } else if (fi.bUnindexed && fi.tiCurrent != TAGID_NULL_) {
            TAGID cur = pdb_find_next_tag_locked(e, fi.tiIndex, fi.tiCurrent);
            while (cur != TAGID_NULL_) {
                TAGID kt = pdb_find_first_tag_locked(e, cur, tKey);
                size_t nlen = 0;
                const WCHAR *ns = kt != TAGID_NULL_ ? pdb_get_string_ptr_locked(e, kt, &nlen) : nullptr;
                if (ns && u16_ascii_ieq(u16_copy_unaligned(ns, nlen), want)) {
                    fi.tiCurrent = cur;
                    res = cur;
                    break;
                }
                cur = pdb_find_next_tag_locked(e, fi.tiIndex, cur);
            }
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    memcpy(pFindInfo, &fi, sizeof(FIND_INFO_));
    return res;
}

/* ==================================================================
 *  HSDB Context, TagRef Mapping & TagRef Readers
 * ================================================================== */

static WINAPI HSDB tt_SdbInitDatabase(DWORD flags, LPCWSTR path)
{
    std::u16string db_path;
    if (path) {
        if (!read_wstr(path, db_path)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    }
    if ((flags & HID_DATABASE_FULLPATH_) && db_path.empty())
        return nullptr;
    /* Non-main DB type bits (0x000F0000 without 0xF0000000) require a database path unless HID_NO_DATABASE. */
    if (db_path.empty() && !(flags & HID_NO_DATABASE_) &&
        (flags & 0x000F0000u) != 0 && (flags & 0xF0000000u) == 0)
        return nullptr;
    /* If a real SDB file exists at db_path, load it into main_pdb so matching/queries work */
    PDB main_pdb = nullptr;
    if (!db_path.empty()) {
        DWORD saved = tt_get_last_error();
        std::vector<BYTE> data;
        bool ok = pdb_read_file_from_disk(db_path, data) && sdb_validate_database(data);
        if (ok) {
            PdbEntry pe;
            pe.path = db_path;
            pe.data = std::move(data);
            pe.for_write = false;
            main_pdb = pdb_register(std::move(pe));
        }
        tt_set_last_error(saved);
        if (!ok && !(flags & HID_DATABASE_FULLPATH_)) return nullptr;
    }

    pthread_mutex_lock(&sdb_lock);
    uintptr_t token = 0;
    if (tt::try_hash_insert_probe(sdb_handles)) {
        for (uint32_t tries = 0; tries < 0x10000u; tries++) {
            uint32_t id = sdb_next_id++;
            if (id == 0) id = sdb_next_id++;
            uintptr_t cand = (uintptr_t)(0x53440000u ^ (id & 0xFFFFu));
            if (id > 0xFFFFu) cand = (uintptr_t)(0x54000000u | (id & 0x00FFFFFFu));
            if (cand && sdb_handles.find(cand) == sdb_handles.end()) {
                SdbEntry se;
                se.flags = flags;
                se.path = std::move(db_path);
                se.main_pdb = main_pdb;
                sdb_handles.emplace(cand, std::move(se));
                token = cand;
                break;
            }
        }
    }
    pthread_mutex_unlock(&sdb_lock);
    if (!token) {
        if (main_pdb) tt_SdbCloseDatabase(main_pdb);
        tt_set_last_error(8);
        return nullptr;
    }
    TT_TRACE("apphelp: SdbInitDatabase(0x%x) -> %p\n", flags, (void *)token);
    return (HSDB)token;
}

static WINAPI HSDB tt_SdbInitDatabaseEx(DWORD flags, LPCWSTR path, WORD arch)
{
    (void)arch;
    return tt_SdbInitDatabase(flags, path);
}

static WINAPI void tt_SdbReleaseDatabase(HSDB hsdb)
{
    if (!hsdb) return;
    PDB main_pdb = nullptr, local_pdb = nullptr;
    std::vector<PDB> custom_pdbs;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it != sdb_handles.end()) {
        main_pdb = it->second.main_pdb;
        local_pdb = it->second.local_pdb;
        custom_pdbs = std::move(it->second.custom_pdbs);
        sdb_handles.erase(it);
    }
    pthread_mutex_unlock(&sdb_lock);
    if (main_pdb) tt_SdbCloseDatabase(main_pdb);
    if (local_pdb) tt_SdbCloseDatabase(local_pdb);
    for (PDB p : custom_pdbs) tt_SdbCloseDatabase(p);
    TT_TRACE("apphelp: SdbReleaseDatabase(%p)\n", hsdb);
}

static WINAPI BOOL tt_SdbOpenLocalDatabase(HSDB hsdb, LPCWSTR path)
{
    if (!hsdb || !path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!sdb_valid_handle(hsdb)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    PDB pdb = tt_SdbOpenDatabase(path, SDB_PATH_DOS_);
    if (!pdb) return FALSE;
    PDB old_local = nullptr;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it != sdb_handles.end()) {
        old_local = it->second.local_pdb;
        it->second.local_pdb = pdb;
    } else {
        pthread_mutex_unlock(&sdb_lock);
        tt_SdbCloseDatabase(pdb);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_unlock(&sdb_lock);
    if (old_local) tt_SdbCloseDatabase(old_local);
    return TRUE;
}

static WINAPI BOOL tt_SdbCloseLocalDatabase(HSDB hsdb)
{
    if (!hsdb) return FALSE;
    PDB old_local = nullptr;
    bool found = false;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it != sdb_handles.end()) {
        old_local = it->second.local_pdb;
        it->second.local_pdb = nullptr;
        found = true;
    }
    pthread_mutex_unlock(&sdb_lock);
    if (!found) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (old_local) tt_SdbCloseDatabase(old_local);
    return TRUE;
}

static WINAPI PDB tt_SdbGetLocalPDB(HSDB hsdb)
{
    if (!hsdb) return nullptr;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    PDB res = (it != sdb_handles.end()) ? it->second.local_pdb : nullptr;
    pthread_mutex_unlock(&sdb_lock);
    return res;
}

static WINAPI BOOL tt_SdbTagRefToTagID(HSDB hsdb, TAGREF trWhich, PDB *ppdb, TAGID *ptiWhich)
{
    if (!hsdb || trWhich == TAGREF_NULL_) return FALSE;
    if (ppdb && !tt_mem_writable(ppdb, sizeof(PDB))) return FALSE;
    if (ptiWhich && !tt_mem_writable(ptiWhich, sizeof(TAGID))) return FALSE;
    PDB pdb = nullptr;
    TAGID ti = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trWhich, &pdb, &ti)) return FALSE;
    if (ppdb) store_ptr(ppdb, pdb);
    if (ptiWhich) store_u32(ptiWhich, ti);
    return TRUE;
}

static WINAPI BOOL tt_SdbTagIDToTagRef(HSDB hsdb, PDB pdb, TAGID tiWhich, TAGREF *ptrWhich)
{
    if (!hsdb || !pdb || !ptrWhich || !tt_mem_writable(ptrWhich, sizeof(TAGREF))) return FALSE;
    TAGREF tr = TAGREF_NULL_;
    if (!sdb_make_tagref(hsdb, pdb, tiWhich, &tr)) return FALSE;
    store_u32(ptrWhich, tr);
    return TRUE;
}

static WINAPI BOOL tt_SdbIsTagrefFromMainDB(TAGREF tr)
{
    return (tr != TAGREF_NULL_ && (tr & TAGREF_DB_MASK_) == 0) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbIsTagrefFromLocalDB(TAGREF tr)
{
    return (tr != TAGREF_NULL_ && (tr & TAGREF_DB_MASK_) == TAGREF_LOCAL_DB_) ? TRUE : FALSE;
}

static WINAPI TAGREF tt_SdbFindFirstTagRef(HSDB hsdb, TAGREF trParent, TAG tag)
{
    PDB pdb = nullptr;
    TAGID tiParent = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trParent, &pdb, &tiParent)) return TAGREF_NULL_;
    TAGID child = tt_SdbFindFirstTag(pdb, tiParent, tag);
    if (child == TAGID_NULL_) return TAGREF_NULL_;
    return (trParent & TAGREF_DB_MASK_) | child;
}

static WINAPI TAGREF tt_SdbFindNextTagRef(HSDB hsdb, TAGREF trParent, TAGREF trPrev)
{
    if ((trParent & TAGREF_DB_MASK_) != (trPrev & TAGREF_DB_MASK_)) return TAGREF_NULL_;
    PDB pdb = nullptr;
    TAGID tiParent = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trParent, &pdb, &tiParent)) return TAGREF_NULL_;
    TAGID next = tt_SdbFindNextTag(pdb, tiParent, trPrev & TAGREF_TI_MASK_);
    if (next == TAGID_NULL_) return TAGREF_NULL_;
    return (trParent & TAGREF_DB_MASK_) | next;
}

static WINAPI BYTE tt_SdbReadBYTETagRef(HSDB hsdb, TAGREF tr, BYTE def_val)
{
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    return sdb_resolve_tagref(hsdb, tr, &pdb, &ti) ? tt_SdbReadBYTETag(pdb, ti, def_val) : def_val;
}

static WINAPI WORD tt_SdbReadWORDTagRef(HSDB hsdb, TAGREF tr, WORD def_val)
{
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    return sdb_resolve_tagref(hsdb, tr, &pdb, &ti) ? tt_SdbReadWORDTag(pdb, ti, def_val) : def_val;
}

static WINAPI DWORD tt_SdbReadDWORDTagRef(HSDB hsdb, TAGREF tr, DWORD def_val)
{
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    return sdb_resolve_tagref(hsdb, tr, &pdb, &ti) ? tt_SdbReadDWORDTag(pdb, ti, def_val) : def_val;
}

static WINAPI ULONGLONG tt_SdbReadQWORDTagRef(HSDB hsdb, TAGREF tr, ULONGLONG def_val)
{
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    return sdb_resolve_tagref(hsdb, tr, &pdb, &ti) ? tt_SdbReadQWORDTag(pdb, ti, def_val) : def_val;
}

static WINAPI BOOL tt_SdbReadStringTagRef(HSDB hsdb, TAGREF tr, LPWSTR buf, DWORD buf_chars)
{
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    return sdb_resolve_tagref(hsdb, tr, &pdb, &ti) ? tt_SdbReadStringTag(pdb, ti, buf, buf_chars) : FALSE;
}

static WINAPI BOOL tt_SdbReadBinaryTagRef(HSDB hsdb, TAGREF tr, BYTE *buf, DWORD buf_size)
{
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    return sdb_resolve_tagref(hsdb, tr, &pdb, &ti) ? tt_SdbReadBinaryTag(pdb, ti, buf, buf_size) : FALSE;
}

/* ==================================================================
 *  GUID, String & Tag Utilities
 * ================================================================== */

static WINAPI LPCWSTR tt_SdbTagToString(TAG tag)
{
    return sdb_tag_to_guest_wstr(tag);
}

static WINAPI BOOL tt_SdbGUIDToString(const GUID *pguid, LPWSTR szGuid, DWORD cchSize)
{
    if (!pguid || !szGuid || cchSize < 39) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    GUID g{};
    if (!read_guid(pguid, &g)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_mem_writable(szGuid, 39 * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string s = format_guid_u16(g);
    memcpy(szGuid, s.data(), s.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(szGuid + s.size(), &nul, sizeof(WCHAR));
    return TRUE;
}

static WINAPI BOOL tt_SdbGUIDFromString(LPCWSTR szGuid, GUID *pguid)
{
    if (!szGuid || !pguid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(pguid, sizeof(GUID))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string s;
    if (!read_wstr(szGuid, s, 64)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    GUID g{};
    if (!parse_guid_u16(s, &g)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(pguid, &g, sizeof(GUID));
    return TRUE;
}

static WINAPI BOOL tt_SdbIsNullGUID(const GUID *pguid)
{
    if (!pguid) return TRUE;
    GUID g{};
    if (!read_guid(pguid, &g)) return FALSE;
    static constexpr GUID zero = {};
    return (g == zero) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbGetStandardDatabaseGUID(HSDB hsdb, DWORD dwDatabaseType, GUID *pGuidDB)
{
    (void)hsdb;
    if (!pGuidDB || !tt_mem_writable(pGuidDB, sizeof(GUID))) return FALSE;
    const GUID *g = nullptr;
    switch (dwDatabaseType) {
    case SDB_DATABASE_MAIN_SHIM_:    g = &GUID_SYSMAIN_SDB; break;
    case SDB_DATABASE_MAIN_MSI_:     g = &GUID_MSIMAIN_SDB; break;
    case SDB_DATABASE_MAIN_DRIVERS_: g = &GUID_DRVMAIN_SDB; break;
    default: return FALSE;
    }
    memcpy(pGuidDB, g, sizeof(GUID));
    return TRUE;
}

static WINAPI BOOL tt_SdbIsStandardDatabase(GUID guidDB)
{
    return (guidDB == GUID_SYSMAIN_SDB || guidDB == GUID_MSIMAIN_SDB || guidDB == GUID_DRVMAIN_SDB) ? TRUE : FALSE;
}

static WINAPI LPWSTR tt_SdbStringDuplicate(LPCWSTR src)
{
    if (!src) return nullptr;
    std::u16string s;
    if (!read_wstr(src, s, 65536)) return nullptr;
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *dst = (WCHAR *)guest_heap_alloc(bytes);
    if (!dst) return nullptr;
    if (!s.empty()) memcpy(dst, s.data(), s.size() * sizeof(WCHAR));
    dst[s.size()] = 0;
    return dst;
}

static WINAPI BOOL tt_SdbStringReplace(LPCWSTR szSource, LPCWSTR szOld, LPCWSTR szNew, LPWSTR szDest, DWORD cchDest)
{
    if (!szSource || !szOld || !szNew || !szDest || cchDest == 0) return FALSE;
    size_t max_chars = (size_t)cchDest - 1u;
    std::u16string src, old_s, new_s;
    if (!read_wstr(szSource, src) || !read_wstr(szOld, old_s) || !read_wstr(szNew, new_s)) return FALSE;
    std::u16string out;
    if (old_s.empty()) {
        if (src.size() > max_chars || !tt::try_str_reserve(out, src.size())) return FALSE;
        out = src;
    } else {
        size_t pos = 0;
        while (pos < src.size()) {
            size_t hit = src.find(old_s, pos);
            if (hit == std::u16string::npos) {
                size_t rem = src.size() - pos;
                if (rem > max_chars - out.size() || !tt::try_str_reserve(out, out.size() + rem)) return FALSE;
                out.append(src, pos, rem);
                break;
            }
            size_t prefix = hit - pos;
            if (prefix > max_chars - out.size() || !tt::try_str_reserve(out, out.size() + prefix)) return FALSE;
            out.append(src, pos, prefix);
            if (new_s.size() > max_chars - out.size() || !tt::try_str_reserve(out, out.size() + new_s.size())) return FALSE;
            out.append(new_s);
            pos = hit + old_s.size();
        }
    }
    size_t dst_bytes = 0;
    if (out.size() + 1 > (size_t)cchDest ||
        !tt::checked_mul(out.size() + 1, sizeof(WCHAR), &dst_bytes) ||
        !tt_mem_writable(szDest, dst_bytes))
        return FALSE;
    if (!out.empty() && !tt_probe_poke_copy(szDest, out.data(), out.size() * sizeof(WCHAR))) return FALSE;
    WCHAR nul = 0;
    if (!tt_probe_poke_copy(szDest + out.size(), &nul, sizeof(WCHAR))) return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_SdbStringReplaceArray(LPCWSTR szSource, const LPCWSTR *rgOld, const LPCWSTR *rgNew,
                                            DWORD count, LPWSTR szDest, DWORD cchDest)
{
    if (!szSource || !szDest || cchDest == 0) return FALSE;
    size_t abytes = 0;
    if (count > 0 && (!rgOld || !rgNew || !tt::checked_mul((size_t)count, sizeof(LPCWSTR), &abytes) ||
                      !tt_mem_readable(rgOld, abytes) || !tt_mem_readable(rgNew, abytes)))
        return FALSE;
    std::u16string cur;
    if (!read_wstr(szSource, cur)) return FALSE;
    auto grow_u16 = [](std::u16string &dst, size_t add) -> bool {
        size_t need = 0;
        return tt::checked_add(dst.size(), add, &need) && tt::try_str_reserve(dst, need);
    };
    std::vector<std::pair<std::u16string, std::u16string>> pairs;
    if (count > 0) {
        if (!tt::try_vec_grow(pairs, count)) return FALSE;
        for (DWORD i = 0; i < count; i++) {
            LPCWSTR po = nullptr, pn = nullptr;
            memcpy(&po, rgOld + i, sizeof(LPCWSTR));
            memcpy(&pn, rgNew + i, sizeof(LPCWSTR));
            std::u16string old_s, new_s;
            if (!po || !pn || !read_wstr(po, old_s) || !read_wstr(pn, new_s)) return FALSE;
            pairs.emplace_back(std::move(old_s), std::move(new_s));
        }
    }
    /* Pre-check if any remaining pass can shrink cur; if not, cur can never become shorter than cchDest. */
    std::vector<uint8_t> can_shrink_after;
    if (count > 0) {
        if (!tt::try_vec_grow(can_shrink_after, count)) return FALSE;
        can_shrink_after.resize(count, 0);
    }
    bool shrink = false;
    for (DWORD i = count; i-- > 0;) {
        can_shrink_after[i] = shrink ? 1 : 0;
        if (!pairs[i].first.empty() && pairs[i].second.size() < pairs[i].first.size()) shrink = true;
    }
    for (DWORD i = 0; i < count; i++) {
        const std::u16string &old_s = pairs[i].first;
        const std::u16string &new_s = pairs[i].second;
        if (old_s.empty()) continue;
        std::u16string next;
        size_t pos = 0;
        while (pos < cur.size()) {
            size_t hit = cur.find(old_s, pos);
            if (hit == std::u16string::npos) {
                size_t rem = cur.size() - pos;
                if (!grow_u16(next, rem)) return FALSE;
                next.append(cur, pos, rem);
                break;
            }
            size_t prefix = hit - pos;
            if (!grow_u16(next, prefix)) return FALSE;
            next.append(cur, pos, prefix);
            if (!grow_u16(next, new_s.size())) return FALSE;
            next.append(new_s);
            if (!can_shrink_after[i] && new_s.size() >= old_s.size() && next.size() >= (size_t)cchDest)
                return FALSE;
            pos = hit + old_s.size();
        }
        cur = std::move(next);
    }
    if (cur.size() + 1 > (size_t)cchDest) return FALSE;
    if (!tt_mem_writable(szDest, (cur.size() + 1) * sizeof(WCHAR))) return FALSE;
    if (!cur.empty()) memcpy(szDest, cur.data(), cur.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(szDest + cur.size(), &nul, sizeof(WCHAR));
    return TRUE;
}

/* ==================================================================
 *  Database Information, Registration & Matching
 * ================================================================== */

static WINAPI BOOL tt_SdbGetDatabaseID(PDB pdb, GUID *pGuidDB)
{
    if (!pdb || !pGuidDB || !tt_mem_writable(pGuidDB, sizeof(GUID))) return FALSE;
    TAGID ti_db = tt_SdbFindFirstTag(pdb, TAGID_ROOT_, TAG_DATABASE_);
    if (ti_db == TAGID_NULL_) return FALSE;
    TAGID ti_id = tt_SdbFindFirstTag(pdb, ti_db, TAG_DATABASE_ID_);
    if (ti_id == TAGID_NULL_) return FALSE;
    if (tt_SdbGetTagDataSize(pdb, ti_id) != sizeof(GUID)) return FALSE;
    return tt_SdbReadBinaryTag(pdb, ti_id, (BYTE *)pGuidDB, sizeof(GUID));
}

static WINAPI BOOL tt_SdbGetDatabaseVersion(LPCWSTR path, DWORD *pdwMajor, DWORD *pdwMinor)
{
    if (!path || !pdwMajor || !pdwMinor) return FALSE;
    if (!tt_mem_writable(pdwMajor, sizeof(DWORD)) || !tt_mem_writable(pdwMinor, sizeof(DWORD)))
        return FALSE;
    std::u16string fpath;
    if (!read_wstr(path, fpath) || fpath.empty()) return FALSE;
    std::vector<BYTE> data;
    if (!pdb_read_file_from_disk(fpath, data)) return FALSE;
    DWORD maj = 0, min = 0;
    memcpy(&maj, data.data(), 4);
    memcpy(&min, data.data() + 4, 4);
    store_u32(pdwMajor, maj);
    store_u32(pdwMinor, min);
    return TRUE;
}

static WINAPI BOOL tt_SdbGetDatabaseInformation(PDB pdb, DB_INFORMATION_ *pInfo)
{
    if (!pdb || !pInfo) {
        ULONG_PTR info[2] = { !pInfo ? 1u : 0u, 0u };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return FALSE;
    }
    if (!tt_mem_writable(pInfo, sizeof(DB_INFORMATION_))) return FALSE;
    DB_INFORMATION_ info{};
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    bool ok = false;
    std::u16string desc;
    if (it != pdb_handles.end() && it->second.data.size() >= SDB_HEADER_SIZE_) {
        PdbEntry &e = it->second;
        memcpy(&info.dwMajor, e.data.data(), 4);
        memcpy(&info.dwMinor, e.data.data() + 4, 4);
        TAGID ti_db = pdb_find_first_tag_locked(e, TAGID_ROOT_, TAG_DATABASE_);
        if (ti_db != TAGID_NULL_) {
            TAGID ti_id = pdb_find_first_tag_locked(e, ti_db, TAG_DATABASE_ID_);
            if (ti_id != TAGID_NULL_) {
                if (pdb_read_binary_locked(e, ti_id, (BYTE *)&info.guidDB, sizeof(GUID)))
                    info.dwFlags |= 1u;
            }
            TAGID ti_name = pdb_find_first_tag_locked(e, ti_db, TAG_NAME_);
            if (ti_name != TAGID_NULL_) {
                size_t nlen = 0;
                const WCHAR *ns = pdb_get_string_ptr_locked(e, ti_name, &nlen);
                if (ns) {
                    if (!tt::try_str_reserve(desc, nlen)) {
                        pthread_mutex_unlock(&pdb_lock);
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return FALSE;
                    }
                    desc.resize(nlen);
                    if (nlen) memcpy(desc.data(), ns, nlen * sizeof(WCHAR));
                }
            }
            TAGID ti_time = pdb_find_first_tag_locked(e, ti_db, TAG_TIME_);
            if (ti_time != TAGID_NULL_)
                info.qwTimeStamp = pdb_read_qword_locked(e, ti_time, 0);
            TAGID ti_plat = pdb_find_first_tag_locked(e, ti_db, TAG_OS_PLATFORM_);
            if (ti_plat != TAGID_NULL_)
                info.dwOSPlatform = pdb_read_dword_locked(e, ti_plat, 0);
        }
        ok = true;
    }
    pthread_mutex_unlock(&pdb_lock);
    if (!ok) return FALSE;
    if (!desc.empty()) {
        WCHAR *s = (WCHAR *)guest_heap_alloc((desc.size() + 1) * sizeof(WCHAR));
        if (s) {
            memcpy(s, desc.data(), desc.size() * sizeof(WCHAR));
            s[desc.size()] = 0;
            info.pszDescription = s;
        }
    }
    memcpy(pInfo, &info, sizeof(info));
    return TRUE;
}

static WINAPI void tt_SdbFreeDatabaseInformation(DB_INFORMATION_ *pInfo)
{
    if (!pInfo || !tt_mem_writable(pInfo, sizeof(DB_INFORMATION_))) return;
    DB_INFORMATION_ info{};
    memcpy(&info, pInfo, sizeof(info));
    if (info.pszDescription) {
        guest_heap_free(info.pszDescription);
        info.pszDescription = nullptr;
        memcpy(pInfo, &info, sizeof(info));
    }
}

static WINAPI BOOL tt_SdbGetDatabaseInformationByName(LPCWSTR path, DB_INFORMATION_ *pInfo)
{
    PDB pdb = tt_SdbOpenDatabase(path, SDB_PATH_DOS_);
    if (!pdb) return FALSE;
    if (!pInfo) {
        tt_SdbCloseDatabase(pdb);
        ULONG_PTR info[2] = { 1u, 0u };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return FALSE;
    }
    BOOL ok = tt_SdbGetDatabaseInformation(pdb, pInfo);
    tt_SdbCloseDatabase(pdb);
    return ok;
}

static WINAPI BOOL tt_SdbRegisterDatabase(LPCWSTR path, DWORD dwDatabaseType)
{
    if (!path) return FALSE;
    std::u16string fpath;
    if (!read_wstr(path, fpath) || fpath.empty()) return FALSE;
    PDB pdb = tt_SdbOpenDatabase(path, SDB_PATH_DOS_);
    if (!pdb) return FALSE;
    GUID gid{};
    BOOL has_id = tt_SdbGetDatabaseID(pdb, &gid);
    tt_SdbCloseDatabase(pdb);
    if (!has_id) return FALSE;

    std::u16string subkey = std::u16string(APPCOMPAT_CUSTOM_KEY) + u"\\" + format_guid_u16(gid);
    auto rcreate = (apphelp_reg_create_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
    auto rset = (apphelp_reg_set_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
    auto rclose = (apphelp_reg_close_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) return FALSE;
    HANDLE hk = nullptr;
    LONG r = rcreate((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, (const WCHAR *)subkey.c_str(),
                     0, nullptr, 0, 0x0002, nullptr, &hk, nullptr);
    if (r != 0) return FALSE;
    static const char16_t val_path[] = u"DatabasePath";
    static const char16_t val_type[] = u"DatabaseType";
    LONG r1 = rset(hk, (const WCHAR *)val_path, 0, 1 /* REG_SZ */,
                   (const BYTE *)fpath.c_str(), (DWORD)((fpath.size() + 1) * sizeof(WCHAR)));
    LONG r2 = rset(hk, (const WCHAR *)val_type, 0, 4 /* REG_DWORD */, (const BYTE *)&dwDatabaseType, sizeof(DWORD));
    rclose(hk);
    return (r1 == 0 && r2 == 0) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbUnregisterDatabase(const GUID *pguidDB)
{
    if (!pguidDB) return FALSE;
    GUID g{};
    if (!read_guid(pguidDB, &g)) return FALSE;
    std::u16string subkey = std::u16string(APPCOMPAT_CUSTOM_KEY) + u"\\" + format_guid_u16(g);
    auto rdel = (apphelp_reg_delkey_t)TT_BL_CACHED("advapi32", "RegDeleteKeyW");
    if (!rdel) return FALSE;
    return rdel((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)subkey.c_str()) == 0 ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbResolveDatabase(HSDB hsdb, const GUID *pguidDB, DWORD *pdwDatabaseType,
                                         LPWSTR pszDatabasePath, DWORD cchDatabasePath)
{
    (void)hsdb;
    if (!pguidDB || !pszDatabasePath || cchDatabasePath == 0) return FALSE;
    GUID g{};
    if (!read_guid(pguidDB, &g)) return FALSE;
    if (pdwDatabaseType && !tt_mem_writable(pdwDatabaseType, sizeof(DWORD))) return FALSE;
    size_t cap_bytes_s = 0;
    if (!tt::checked_mul((size_t)cchDatabasePath, sizeof(WCHAR), &cap_bytes_s) || cap_bytes_s > UINT32_MAX)
        return FALSE;
    DWORD cap_bytes = (DWORD)cap_bytes_s;
    if (!tt_mem_writable(pszDatabasePath, cap_bytes)) return FALSE;
    std::u16string subkey = std::u16string(APPCOMPAT_CUSTOM_KEY) + u"\\" + format_guid_u16(g);
    auto ropen = (apphelp_reg_open_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
    auto rquery = (apphelp_reg_query_t)TT_BL_CACHED("advapi32", "RegQueryValueExW");
    auto rclose = (apphelp_reg_close_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return FALSE;
    HANDLE hk = nullptr;
    if (ropen((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)subkey.c_str(), 0, 0x20019, &hk) != 0)
        return FALSE;
    static const char16_t val_path[] = u"DatabasePath";
    static const char16_t val_type[] = u"DatabaseType";
    DWORD rtype = 0, cb = cap_bytes;
    LONG r = rquery(hk, (const WCHAR *)val_path, nullptr, &rtype, (BYTE *)pszDatabasePath, &cb);
    bool ok = (r == 0 && (rtype == 1 || rtype == 2) && cb >= sizeof(WCHAR) && cb <= cap_bytes);
    if (ok) {
        size_t wlen = cb / sizeof(WCHAR);
        WCHAR nul = 0;
        if (wlen >= (size_t)cchDatabasePath)
            memcpy(pszDatabasePath + (size_t)cchDatabasePath - 1, &nul, sizeof(WCHAR));
        else
            memcpy(pszDatabasePath + wlen, &nul, sizeof(WCHAR));
        if (pdwDatabaseType) {
            DWORD dt = 0, dcb = sizeof(DWORD);
            if (rquery(hk, (const WCHAR *)val_type, nullptr, nullptr, (BYTE *)&dt, &dcb) == 0)
                store_u32(pdwDatabaseType, dt);
        }
    }
    rclose(hk);
    return ok ? TRUE : FALSE;
}

static bool sdb_resolve_db_path(const GUID &g, std::u16string &out)
{
    out.clear();
    std::u16string subkey = std::u16string(APPCOMPAT_CUSTOM_KEY) + u"\\" + format_guid_u16(g);
    auto ropen = (apphelp_reg_open_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
    auto rquery = (apphelp_reg_query_t)TT_BL_CACHED("advapi32", "RegQueryValueExW");
    auto rclose = (apphelp_reg_close_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return false;
    HANDLE hk = nullptr;
    if (ropen((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)subkey.c_str(), 0, 0x20019, &hk) != 0)
        return false;
    static const char16_t val_path[] = u"DatabasePath";
    DWORD rtype = 0, cb = 0;
    LONG r = rquery(hk, (const WCHAR *)val_path, nullptr, &rtype, nullptr, &cb);
    std::vector<WCHAR> buf;
    bool ok = false;
    if (r == 0 && (rtype == 1 || rtype == 2) && cb >= sizeof(WCHAR)) {
        for (int tries = 0; tries < 8; tries++) {
            size_t chars = (size_t)(cb / sizeof(WCHAR)) + 2u;
            size_t buf_bytes = 0;
            if (!tt::checked_mul(chars - 1u, sizeof(WCHAR), &buf_bytes) || buf_bytes > UINT32_MAX ||
                !tt::try_vec_grow(buf, chars)) break;
            buf.assign(chars, 0);
            DWORD got = (DWORD)buf_bytes;
            r = rquery(hk, (const WCHAR *)val_path, nullptr, &rtype, (BYTE *)buf.data(), &got);
            if (r == 0) {
                if ((rtype == 1 || rtype == 2) && got >= sizeof(WCHAR)) {
                    size_t wlen = got / sizeof(WCHAR);
                    if (wlen >= chars) wlen = chars - 1u;
                    buf[wlen] = 0;
                    size_t slen = 0;
                    while (slen < wlen && buf[slen] != 0) slen++;
                    if (tt::try_str_reserve(out, slen)) {
                        out.assign((const char16_t *)buf.data(), slen);
                        ok = true;
                    }
                }
                break;
            }
            if (r != 234 /* ERROR_MORE_DATA */ || got < sizeof(WCHAR)) break;
            cb = got;
        }
    }
    rclose(hk);
    return ok;
}

static WINAPI PDB tt_SdbOpenDbFromGuid(HSDB hsdb, const GUID *pguidDB)
{
    (void)hsdb;
    if (!pguidDB) return nullptr;
    GUID g{};
    if (!read_guid(pguidDB, &g)) return nullptr;
    std::u16string path;
    if (!sdb_resolve_db_path(g, path) || path.empty()) return nullptr;
    return tt_SdbOpenDatabase((LPCWSTR)path.c_str(), SDB_PATH_DOS_);
}

static WINAPI BOOL tt_SdbGetNthUserSdb(HSDB hsdb, LPCWSTR szItemName, DWORD *pdwFlags, DWORD dwIndex, GUID *pGuidDB)
{
    (void)hsdb; (void)szItemName;
    if (!pGuidDB || !tt_mem_writable(pGuidDB, sizeof(GUID))) return FALSE;
    if (pdwFlags && !tt_mem_writable(pdwFlags, sizeof(DWORD))) return FALSE;
    auto ropen = (apphelp_reg_open_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
    auto renum = (apphelp_reg_enumkey_t)TT_BL_CACHED("advapi32", "RegEnumKeyExW");
    auto rclose = (apphelp_reg_close_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (!ropen || !renum || !rclose) return FALSE;
    HANDLE hk = nullptr;
    if (ropen((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)APPCOMPAT_CUSTOM_KEY, 0, 0x20019, &hk) != 0)
        return FALSE;
    WCHAR name[64] = {};
    DWORD nlen = 64;
    LONG r = renum(hk, dwIndex, name, &nlen, nullptr, nullptr, nullptr, nullptr);
    rclose(hk);
    if (r != 0) return FALSE;
    GUID g{};
    if (!parse_guid_u16(std::u16string((const char16_t *)name, nlen), &g)) return FALSE;
    memcpy(pGuidDB, &g, sizeof(GUID));
    if (pdwFlags) store_u32(pdwFlags, 0);
    return TRUE;
}

static WINAPI BOOL tt_SdbGetMatchingExe(HSDB hsdb, LPCWSTR path, LPCWSTR module_name, LPCWSTR env,
                                        DWORD flags, SDBQUERYRESULT_ *result)
{
    (void)flags;
    if (!path || !result) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (hsdb && !sdb_valid_handle(hsdb)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    std::u16string exe_path;
    if (!read_wstr(path, exe_path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (exe_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    if (module_name && !probe_wstr(module_name)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (env && !tt_mem_readable(env, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!tt_mem_writable(result, sizeof(SDBQUERYRESULT_))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    SDBQUERYRESULT_ qr{};
    std::u16string target_name = basename_u16(exe_path);

    if (hsdb) {
        PDB main_pdb = nullptr, local_pdb = nullptr;
        pthread_mutex_lock(&sdb_lock);
        auto it = sdb_handles.find((uintptr_t)hsdb);
        if (it != sdb_handles.end()) {
            main_pdb = it->second.main_pdb;
            local_pdb = it->second.local_pdb;
        }
        pthread_mutex_unlock(&sdb_lock);

        auto scan_pdb = [&](PDB pdb, DWORD slot_mask) {
            if (!pdb) return;
            pthread_mutex_lock(&pdb_lock);
            auto pit = pdb_handles.find((uintptr_t)pdb);
            if (pit != pdb_handles.end()) {
                PdbEntry &pe = pit->second;
                TAGID ti_db = pdb_find_first_tag_locked(pe, TAGID_ROOT_, TAG_DATABASE_);
                if (ti_db != TAGID_NULL_) {
                    GUID db_guid{};
                    TAGID ti_dbid = pdb_find_first_tag_locked(pe, ti_db, TAG_DATABASE_ID_);
                    if (ti_dbid != TAGID_NULL_)
                        pdb_read_binary_locked(pe, ti_dbid, (BYTE *)&db_guid, sizeof(GUID));
                    TAGID cur = pdb_find_first_tag_locked(pe, ti_db, TAG_EXE_);
                    while (cur != TAGID_NULL_ && qr.dwExeCount < SDB_MAX_EXES_) {
                        TAGID ti_name = pdb_find_first_tag_locked(pe, cur, TAG_NAME_);
                        size_t nlen = 0;
                        const WCHAR *ns = ti_name != TAGID_NULL_ ? pdb_get_string_ptr_locked(pe, ti_name, &nlen) : nullptr;
                        if (ns && u16_ascii_ieq(u16_copy_unaligned(ns, nlen), target_name)) {
                            qr.atrExes[qr.dwExeCount] = slot_mask | cur;
                            qr.rgGuidDB[qr.dwExeCount] = db_guid;
                            if (qr.dwExeCount == 0) {
                                TAGID ti_eid = pdb_find_first_tag_locked(pe, cur, TAG_EXE_ID_);
                                if (ti_eid != TAGID_NULL_)
                                    pdb_read_binary_locked(pe, ti_eid, (BYTE *)&qr.guidID, sizeof(GUID));
                            }
                            qr.dwExeCount++;
                        }
                        cur = pdb_find_next_tag_locked(pe, ti_db, cur);
                    }
                }
            }
            pthread_mutex_unlock(&pdb_lock);
        };
        scan_pdb(main_pdb, 0u);
        scan_pdb(local_pdb, TAGREF_LOCAL_DB_);
    }

    memcpy(result, &qr, sizeof(SDBQUERYRESULT_));
    return qr.dwExeCount > 0 ? TRUE : FALSE;
}

static WINAPI void tt_SdbReleaseMatchingExe(HSDB hsdb, TAGREF trExe)
{
    if (!hsdb || !trExe) return;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it != sdb_handles.end()) it->second.active_matches.erase(trExe);
    pthread_mutex_unlock(&sdb_lock);
}

static WINAPI BOOL tt_SdbGetDatabaseMatch(HSDB hsdb, LPCWSTR szPath, HANDLE hFile, void *pUnk, DWORD dwFlags)
{
    (void)hFile; (void)pUnk;
    SDBQUERYRESULT_ qr{};
    return tt_SdbGetMatchingExe(hsdb, szPath, nullptr, nullptr, dwFlags, &qr);
}

/* ==================================================================
 *  AppCompat Data Pack / Unpack
 * ================================================================== */

static WINAPI BOOL tt_SdbPackAppCompatData(HSDB hsdb, SDBQUERYRESULT_ *pQueryResult, void **ppData, DWORD *pdwDataSize)
{
    (void)hsdb;
    if (!pQueryResult || !ppData || !pdwDataSize) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(pQueryResult, sizeof(SDBQUERYRESULT_)) ||
        !tt_mem_writable(ppData, sizeof(void *)) ||
        !tt_mem_writable(pdwDataSize, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    PackedAppCompatData *pkt = (PackedAppCompatData *)guest_heap_alloc(sizeof(PackedAppCompatData));
    if (!pkt) { tt_set_last_error(8); return FALSE; }
    pkt->dwMagic = ACPD_MAGIC_;
    pkt->cbSize = (DWORD)sizeof(PackedAppCompatData);
    memcpy(&pkt->query, pQueryResult, sizeof(SDBQUERYRESULT_));
    store_ptr(ppData, pkt);
    store_u32(pdwDataSize, (DWORD)sizeof(PackedAppCompatData));
    return TRUE;
}

static WINAPI BOOL tt_SdbUnpackAppCompatData(HSDB hsdb, LPCWSTR pszImageName, void *pData, SDBQUERYRESULT_ *pQueryResult)
{
    (void)hsdb; (void)pszImageName;
    if (!pData || !pQueryResult) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(pData, sizeof(PackedAppCompatData)) ||
        !tt_mem_writable(pQueryResult, sizeof(SDBQUERYRESULT_))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    PackedAppCompatData pkt{};
    memcpy(&pkt, pData, sizeof(pkt));
    if (pkt.dwMagic != ACPD_MAGIC_ || pkt.cbSize < sizeof(PackedAppCompatData)) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    memcpy(pQueryResult, &pkt.query, sizeof(SDBQUERYRESULT_));
    return TRUE;
}

static WINAPI DWORD tt_SdbGetAppCompatDataSize(void *pData)
{
    if (!pData || !tt_mem_readable(pData, 8)) return 0;
    DWORD magic = 0, sz = 0;
    memcpy(&magic, pData, 4);
    memcpy(&sz, (const BYTE *)pData + 4, 4);
    return (magic == ACPD_MAGIC_) ? sz : 0u;
}

static WINAPI BOOL tt_ApphelpCreateAppcompatData(LPCWSTR szPath, void **ppData, DWORD *pdwSize)
{
    if (!szPath || !ppData || !pdwSize) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!probe_wstr(szPath)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    SDBQUERYRESULT_ qr{};
    return tt_SdbPackAppCompatData(nullptr, &qr, ppData, pdwSize);
}

/* ==================================================================
 *  File Attributes & PE Inspection
 * ================================================================== */

static WINAPI BOOL tt_SdbGetFileAttributes(LPCWSTR lpwszFileName, ATTRINFO_ **ppAttrInfo, DWORD *lpdwAttrCount)
{
    if (!lpwszFileName || !ppAttrInfo || !lpdwAttrCount) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(ppAttrInfo, sizeof(ATTRINFO_ *)) || !tt_mem_writable(lpdwAttrCount, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    std::u16string path;
    if (!read_wstr(lpwszFileName, path) || path.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::vector<BYTE> head;
    int64_t fsz = 0;
    if (!read_file_head(path, head, &fsz)) return FALSE;

    constexpr DWORD ATTR_COUNT = 6;
    ATTRINFO_ *attrs = (ATTRINFO_ *)guest_heap_alloc(ATTR_COUNT * sizeof(ATTRINFO_));
    if (!attrs) { tt_set_last_error(8); return FALSE; }

    /* 0: TAG_SIZE */
    attrs[0].tAttrID = TAG_SIZE_;
    attrs[0].dwFlags = ATTRIBUTE_AVAILABLE_;
    attrs[0].dwAttr  = (DWORD)(fsz > 0xFFFFFFFFLL ? 0xFFFFFFFFu : (DWORD)fsz);

    /* 1: TAG_CHECKSUM (simple rolling 32-bit checksum over first 4KB) */
    DWORD csum = 0;
    size_t cend = std::min<size_t>(head.size(), 4096);
    for (size_t i = 0; i + 4 <= cend; i += 4) {
        DWORD w = 0;
        memcpy(&w, head.data() + i, 4);
        csum = ((csum << 1) | (csum >> 31)) ^ w;
    }
    attrs[1].tAttrID = TAG_CHECKSUM_;
    attrs[1].dwFlags = ATTRIBUTE_AVAILABLE_;
    attrs[1].dwAttr  = csum;

    /* 2: TAG_MODULE_TYPE */
    DWORD mtype = detect_file_image_type_from_bytes(head);
    attrs[2].tAttrID = TAG_MODULE_TYPE_;
    attrs[2].dwFlags = ATTRIBUTE_AVAILABLE_;
    attrs[2].dwAttr  = mtype;

    /* 3: TAG_PE_CHECKSUM, 4: TAG_LINK_DATE, 5: TAG_LINKER_VERSION */
    attrs[3].tAttrID = TAG_PE_CHECKSUM_;
    attrs[4].tAttrID = TAG_LINK_DATE_;
    attrs[5].tAttrID = TAG_LINKER_VERSION_;
    attrs[3].dwFlags = attrs[4].dwFlags = attrs[5].dwFlags = ATTRIBUTE_FAILED_;

    tt_pe_view pe{};
    if (mtype >= 3 && tt_pe_parse(head.data(), head.size(), &pe, false)) {
        attrs[4].dwFlags = ATTRIBUTE_AVAILABLE_;
        attrs[4].dwAttr  = pe.timestamp;
        attrs[5].dwFlags = ATTRIBUTE_AVAILABLE_;
        attrs[5].dwAttr  = ((DWORD)pe.linker_major << 8) | (DWORD)pe.linker_minor;
        attrs[3].dwFlags = ATTRIBUTE_AVAILABLE_;
        attrs[3].dwAttr  = pe.checksum;
    }

    store_ptr(ppAttrInfo, attrs);
    store_u32(lpdwAttrCount, ATTR_COUNT);
    return TRUE;
}

static WINAPI BOOL tt_SdbFreeFileAttributes(ATTRINFO_ *pAttrInfo)
{
    if (!pAttrInfo) return FALSE;
    guest_heap_free(pAttrInfo);
    return TRUE;
}

static WINAPI BOOL tt_SdbFormatAttribute(const ATTRINFO_ *pAttrInfo, LPWSTR pchBuffer, DWORD dwBufferSize)
{
    if (!pAttrInfo || !pchBuffer || dwBufferSize == 0) return FALSE;
    if (!tt_mem_readable(pAttrInfo, sizeof(ATTRINFO_))) return FALSE;
    ATTRINFO_ ai{};
    memcpy(&ai, pAttrInfo, sizeof(ai));
    const WCHAR *tname = sdb_tag_to_wstr(ai.tAttrID);
    char ascii[256];
    char tn[64];
    size_t i = 0;
    while (i < 63 && tname[i]) { tn[i] = (char)(tname[i] & 0x7Fu); i++; }
    tn[i] = 0;
    WORD ttype = ai.tAttrID & TAG_TYPE_MASK_;
    if (ttype == TAG_TYPE_DWORD_)
        snprintf(ascii, sizeof(ascii), "%s=\"0x%08x\"", tn, (unsigned)ai.dwAttr);
    else if (ttype == TAG_TYPE_QWORD_)
        snprintf(ascii, sizeof(ascii), "%s=\"0x%016llx\"", tn, (unsigned long long)ai.ullAttr);
    else
        snprintf(ascii, sizeof(ascii), "%s=\"\"", tn);
    size_t len = strlen(ascii);
    if (len + 1 > (size_t)dwBufferSize) return FALSE;
    if (!tt_mem_writable(pchBuffer, (len + 1) * sizeof(WCHAR))) return FALSE;
    for (size_t j = 0; j <= len; j++) {
        WCHAR c = (WCHAR)(unsigned char)ascii[j];
        memcpy(pchBuffer + j, &c, sizeof(WCHAR));
    }
    return TRUE;
}

static WINAPI BOOL tt_ApphelpGetFileAttributes(LPCWSTR path, ATTRINFO_ **ppAttr, DWORD *pdwCount)
{
    return tt_SdbGetFileAttributes(path, ppAttr, pdwCount);
}

static WINAPI BOOL tt_ApphelpFreeFileAttributes(ATTRINFO_ *pAttr)
{
    return tt_SdbFreeFileAttributes(pAttr);
}

static WINAPI DWORD tt_SdbGetFileImageType(LPCWSTR path)
{
    if (!path) return 0;
    std::u16string fpath;
    if (!read_wstr(path, fpath) || fpath.empty()) return 0;
    std::vector<BYTE> head;
    if (!read_file_head(fpath, head, nullptr)) return 0;
    return detect_file_image_type_from_bytes(head);
}

static WINAPI DWORD tt_SdbGetFileImageTypeEx(LPCWSTR path, HANDLE hFile)
{
    (void)hFile;
    return tt_SdbGetFileImageType(path);
}

static WINAPI void *tt_SdbGetFileInfo(HSDB hsdb, LPCWSTR path, HANDLE hFile, void *pImageBase, DWORD dwImageSize, BOOL bNoCache)
{
    (void)hsdb; (void)hFile; (void)pImageBase; (void)dwImageSize; (void)bNoCache;
    ATTRINFO_ *attrs = nullptr;
    DWORD cnt = 0;
    if (!tt_SdbGetFileAttributes(path, &attrs, &cnt)) return nullptr;
    return attrs;
}

static WINAPI void tt_SdbFreeFileInfo(void *pFileInfo)
{
    if (pFileInfo) guest_heap_free(pFileInfo);
}

/* ==================================================================
 *  SDB Query Data / Layers / Flags / Apphelp Details / MSI
 * ================================================================== */

static WINAPI DWORD tt_SdbQueryDataExTagID(PDB pdb, TAGID tiExe, LPCWSTR lpszDataName, DWORD *lpdwDataType,
                                           void *lpBuffer, DWORD *lpcbBufferSize, TAGID *ptiData)
{
    if (!pdb || !lpcbBufferSize || !tt_mem_writable(lpcbBufferSize, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (lpdwDataType && !tt_mem_writable(lpdwDataType, sizeof(DWORD))) return ERROR_NOACCESS;
    if (ptiData && !tt_mem_writable(ptiData, sizeof(TAGID))) return ERROR_NOACCESS;

    std::u16string want_name;
    if (lpszDataName) {
        if (!read_wstr(lpszDataName, want_name)) return ERROR_NOACCESS;
    }

    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it == pdb_handles.end()) {
        pthread_mutex_unlock(&pdb_lock);
        return ERROR_INVALID_HANDLE;
    }
    PdbEntry &e = it->second;
    TAGID ti_data = lpszDataName
        ? pdb_find_first_named_tag_locked(e, tiExe, TAG_DATA_, TAG_NAME_, want_name)
        : pdb_find_first_tag_locked(e, tiExe, TAG_DATA_);
    if (ti_data == TAGID_NULL_) {
        pthread_mutex_unlock(&pdb_lock);
        return 2 /* ERROR_FILE_NOT_FOUND */;
    }
    DWORD vtype = 0;
    TAGID ti_vt = pdb_find_first_tag_locked(e, ti_data, TAG_DATA_VALUETYPE_);
    if (ti_vt != TAGID_NULL_) vtype = pdb_read_dword_locked(e, ti_vt, 0);

    std::vector<BYTE> payload;
    bool payload_oom = false;
    TAGID ti_val = TAGID_NULL_;
    if ((ti_val = pdb_find_first_tag_locked(e, ti_data, TAG_DATA_DWORD_)) != TAGID_NULL_) {
        if (!vtype) vtype = 4 /* REG_DWORD */;
        DWORD v = pdb_read_dword_locked(e, ti_val, 0);
        if (!tt::try_vec_grow(payload, 4)) payload_oom = true;
        else { payload.resize(4); memcpy(payload.data(), &v, 4); }
    } else if ((ti_val = pdb_find_first_tag_locked(e, ti_data, TAG_DATA_QWORD_)) != TAGID_NULL_) {
        if (!vtype) vtype = 11 /* REG_QWORD */;
        ULONGLONG v = pdb_read_qword_locked(e, ti_val, 0);
        if (!tt::try_vec_grow(payload, 8)) payload_oom = true;
        else { payload.resize(8); memcpy(payload.data(), &v, 8); }
    } else if ((ti_val = pdb_find_first_tag_locked(e, ti_data, TAG_DATA_STRING_)) != TAGID_NULL_) {
        if (!vtype) vtype = 1 /* REG_SZ */;
        size_t n = 0;
        const WCHAR *s = pdb_get_string_ptr_locked(e, ti_val, &n);
        if (s) {
            size_t need = 0;
            if (!tt::checked_add(n, (size_t)1u, &need) || !tt::checked_mul(need, sizeof(WCHAR), &need) ||
                !tt::try_vec_grow(payload, need)) {
                payload_oom = true;
            } else {
                payload.resize(need, 0);
                if (n) memcpy(payload.data(), s, n * sizeof(WCHAR));
            }
        }
    } else if ((ti_val = pdb_find_first_tag_locked(e, ti_data, TAG_DATA_BITS_)) != TAGID_NULL_) {
        if (!vtype) vtype = 3 /* REG_BINARY */;
        WORD bt = 0; size_t bh = 0, bd = 0;
        if (sdb_parse_tag_header(e.data, (size_t)ti_val, e.data.size(), &bt, &bh, &bd) && bd > 0) {
            if (!tt::try_vec_grow(payload, bd)) payload_oom = true;
            else payload.assign(e.data.begin() + (size_t)ti_val + bh, e.data.begin() + (size_t)ti_val + bh + bd);
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    if (payload_oom) return ERROR_NOT_ENOUGH_MEMORY;

    if (lpdwDataType) store_u32(lpdwDataType, vtype);
    if (ptiData) store_u32(ptiData, ti_data);
    DWORD cap = 0;
    memcpy(&cap, lpcbBufferSize, sizeof(DWORD));
    store_u32(lpcbBufferSize, (DWORD)payload.size());
    if (!lpBuffer || cap < payload.size()) return 122 /* ERROR_INSUFFICIENT_BUFFER */;
    if (!payload.empty()) {
        if (!tt_mem_writable(lpBuffer, payload.size())) return ERROR_NOACCESS;
        memcpy(lpBuffer, payload.data(), payload.size());
    }
    return 0 /* ERROR_SUCCESS */;
}

static WINAPI DWORD tt_SdbQueryDataEx(HSDB hsdb, TAGREF trExe, LPCWSTR lpszDataName, DWORD *lpdwDataType,
                                      void *lpBuffer, DWORD *lpcbBufferSize, TAGREF *ptrData)
{
    if (ptrData && !tt_mem_writable(ptrData, sizeof(TAGREF))) return ERROR_NOACCESS;
    PDB pdb = nullptr;
    TAGID tiExe = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trExe, &pdb, &tiExe)) return ERROR_INVALID_HANDLE;
    TAGID tiData = TAGID_NULL_;
    DWORD rc = tt_SdbQueryDataExTagID(pdb, tiExe, lpszDataName, lpdwDataType, lpBuffer, lpcbBufferSize, &tiData);
    if (rc == 0 && ptrData)
        store_u32(ptrData, (trExe & TAGREF_DB_MASK_) | tiData);
    return rc;
}

static WINAPI DWORD tt_SdbQueryData(HSDB hsdb, TAGREF trExe, LPCWSTR lpszDataName, DWORD *lpdwDataType,
                                    void *lpBuffer, DWORD *lpcbBufferSize)
{
    return tt_SdbQueryDataEx(hsdb, trExe, lpszDataName, lpdwDataType, lpBuffer, lpcbBufferSize, nullptr);
}

static WINAPI BOOL tt_SdbQueryContext(HSDB hsdb, TAGREF trContext, void *pUnk)
{
    (void)hsdb; (void)trContext;
    if (!pUnk || !tt_mem_writable(pUnk, sizeof(DWORD))) {
        tt_set_last_error(pUnk ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_SdbQueryName(HSDB hsdb, TAGREF tr, LPWSTR szBuf, DWORD cchBuf)
{
    TAGREF trName = tt_SdbFindFirstTagRef(hsdb, tr, TAG_NAME_);
    if (trName == TAGREF_NULL_) return FALSE;
    return tt_SdbReadStringTagRef(hsdb, trName, szBuf, cchBuf);
}

static WINAPI BOOL tt_SdbGetEntryFlags(const GUID *pguidID, DWORD *pdwFlags)
{
    if (!pguidID || !pdwFlags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(pdwFlags, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    GUID g{};
    if (!read_guid(pguidID, &g)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string key = format_guid_u16(g);
    DWORD fl = 0;
    pthread_mutex_lock(&se_lock);
    auto it = g_entry_flags.find(key);
    if (it != g_entry_flags.end()) fl = it->second;
    pthread_mutex_unlock(&se_lock);
    store_u32(pdwFlags, fl);
    return TRUE;
}

static WINAPI BOOL tt_SdbSetEntryFlags(const GUID *pguidID, DWORD dwFlags)
{
    if (!pguidID) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    GUID g{};
    if (!read_guid(pguidID, &g)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string key = format_guid_u16(g);
    pthread_mutex_lock(&se_lock);
    auto it = g_entry_flags.find(key);
    if (it == g_entry_flags.end()) {
        if (!tt::try_hash_insert_probe(g_entry_flags)) {
            pthread_mutex_unlock(&se_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_entry_flags.emplace(std::move(key), dwFlags);
    } else {
        it->second = dwFlags;
    }
    pthread_mutex_unlock(&se_lock);
    return TRUE;
}

struct SDBENTRYINFO_ {
    DWORD dwFlags;
    GUID  guidID;
};

static WINAPI BOOL tt_SdbReadEntryInformation(HSDB hsdb, TAGREF trExe, void *pEntryInfo)
{
    if (!pEntryInfo || !tt_mem_writable(pEntryInfo, sizeof(SDBENTRYINFO_))) {
        tt_set_last_error(pEntryInfo ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trExe, &pdb, &ti)) return FALSE;
    SDBENTRYINFO_ info{};
    TAGID ti_id = tt_SdbFindFirstTag(pdb, ti, TAG_EXE_ID_);
    if (ti_id != TAGID_NULL_ && tt_SdbGetTagDataSize(pdb, ti_id) == sizeof(GUID))
        tt_SdbReadBinaryTag(pdb, ti_id, (BYTE *)&info.guidID, sizeof(GUID));
    tt_SdbGetEntryFlags(&info.guidID, &info.dwFlags);
    memcpy(pEntryInfo, &info, sizeof(info));
    return TRUE;
}

static WINAPI BOOL tt_SdbReadPatchBits(HSDB hsdb, TAGREF trPatch, BYTE *pBuf, DWORD *pcbBuf)
{
    if (!pcbBuf || !tt_mem_writable(pcbBuf, sizeof(DWORD))) return FALSE;
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trPatch, &pdb, &ti)) return FALSE;
    TAGID ti_bits = tt_SdbFindFirstTag(pdb, ti, TAG_PATCH_BITS_);
    if (ti_bits == TAGID_NULL_) return FALSE;
    DWORD sz = tt_SdbGetTagDataSize(pdb, ti_bits);
    DWORD cap = 0;
    memcpy(&cap, pcbBuf, sizeof(DWORD));
    store_u32(pcbBuf, sz);
    if (!pBuf || cap < sz) return FALSE;
    return tt_SdbReadBinaryTag(pdb, ti_bits, pBuf, sz);
}

static WINAPI TAGID tt_SdbGetItemFromItemRef(HSDB hsdb, TAGREF trRef, TAG tTagID, PDB *ppdb)
{
    if (ppdb && !tt_mem_writable(ppdb, sizeof(PDB))) return TAGID_NULL_;
    PDB pdb = nullptr; TAGID tiRef = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trRef, &pdb, &tiRef)) return TAGID_NULL_;
    if (ppdb) store_ptr(ppdb, pdb);
    TAGID ti_id = tt_SdbFindFirstTag(pdb, tiRef, tTagID);
    return ti_id != TAGID_NULL_ ? (TAGID)tt_SdbReadDWORDTag(pdb, ti_id, TAGID_NULL_) : TAGID_NULL_;
}

static WINAPI TAGREF tt_SdbGetLayerTagRef(HSDB hsdb, LPCWSTR szLayerName)
{
    if (!hsdb || !szLayerName) return TAGREF_NULL_;
    std::u16string name;
    if (!read_wstr(szLayerName, name) || name.empty()) return TAGREF_NULL_;
    PDB main_pdb = nullptr, local_pdb = nullptr;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it != sdb_handles.end()) {
        main_pdb = it->second.main_pdb;
        local_pdb = it->second.local_pdb;
    }
    pthread_mutex_unlock(&sdb_lock);
    auto find_layer = [&](PDB pdb, DWORD slot) -> TAGREF {
        if (!pdb) return TAGREF_NULL_;
        TAGID db = tt_SdbFindFirstTag(pdb, TAGID_ROOT_, TAG_DATABASE_);
        if (db == TAGID_NULL_) return TAGREF_NULL_;
        TAGID layer = tt_SdbFindFirstNamedTag(pdb, db, TAG_LAYER_, TAG_NAME_, szLayerName);
        return layer != TAGID_NULL_ ? (slot | layer) : TAGREF_NULL_;
    };
    TAGREF r = find_layer(local_pdb, TAGREF_LOCAL_DB_);
    if (r == TAGREF_NULL_) r = find_layer(main_pdb, 0u);
    return r;
}

static WINAPI TAGID tt_SdbGetNamedLayer(PDB pdb, LPCWSTR szLayerName)
{
    if (!pdb || !szLayerName) return TAGID_NULL_;
    TAGID db = tt_SdbFindFirstTag(pdb, TAGID_ROOT_, TAG_DATABASE_);
    if (db == TAGID_NULL_) return TAGID_NULL_;
    return tt_SdbFindFirstNamedTag(pdb, db, TAG_LAYER_, TAG_NAME_, szLayerName);
}

static WINAPI BOOL tt_SdbGetLayerName(HSDB hsdb, TAGREF trLayer, LPWSTR szName, DWORD cchName)
{
    return tt_SdbQueryName(hsdb, trLayer, szName, cchName);
}

static WINAPI BOOL tt_SdbAddLayerTagRefToQuery(SDBQUERYRESULT_ *pQuery, TAGREF trLayer)
{
    if (!pQuery || trLayer == TAGREF_NULL_ || !tt_mem_writable(pQuery, sizeof(SDBQUERYRESULT_))) return FALSE;
    SDBQUERYRESULT_ qr{};
    memcpy(&qr, pQuery, sizeof(qr));
    for (DWORD i = 0; i < qr.dwLayerCount && i < SDB_MAX_LAYERS_; i++) {
        if (qr.atrLayers[i] == trLayer) return TRUE;
    }
    if (qr.dwLayerCount >= SDB_MAX_LAYERS_) return FALSE;
    qr.atrLayers[qr.dwLayerCount++] = trLayer;
    memcpy(pQuery, &qr, sizeof(qr));
    return TRUE;
}

static WINAPI BOOL tt_SdbBuildCompatEnvVariables(HSDB hsdb, LPCWSTR szPath, const SDBQUERYRESULT_ *pQuery,
                                                 void *pEnv, DWORD dwFlags)
{
    (void)hsdb; (void)pEnv; (void)dwFlags;
    if (!szPath || !pQuery) return FALSE;
    if (!probe_wstr(szPath) || !tt_mem_readable(pQuery, sizeof(SDBQUERYRESULT_))) return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_SdbQueryFlagInfo(HSDB hsdb, TAGREF trFlag, void **ppFlagInfo)
{
    (void)hsdb; (void)trFlag;
    if (!ppFlagInfo || !tt_mem_writable(ppFlagInfo, sizeof(void *))) return FALSE;
    store_ptr(ppFlagInfo, nullptr);
    return FALSE;
}

static WINAPI void tt_SdbFreeFlagInfo(void *pFlagInfo)
{
    if (pFlagInfo) guest_heap_free(pFlagInfo);
}

static WINAPI BOOL tt_SdbQueryBlockUpgrade(HSDB hsdb, TAGREF trExe, DWORD *pdwBlock)
{
    if (pdwBlock && !tt_mem_writable(pdwBlock, sizeof(DWORD))) return FALSE;
    TAGREF trBlock = tt_SdbFindFirstTagRef(hsdb, trExe, TAG_BLOCK_UPGRADE_);
    BOOL blocked = (trBlock != TAGREF_NULL_) ? TRUE : FALSE;
    if (pdwBlock) store_u32(pdwBlock, blocked ? 1u : 0u);
    return blocked;
}

static WINAPI BOOL tt_SdbQueryReinstallUpgrade(HSDB hsdb, TAGREF trExe, DWORD *pdwReinstall)
{
    (void)hsdb; (void)trExe;
    if (pdwReinstall && !tt_mem_writable(pdwReinstall, sizeof(DWORD))) return FALSE;
    if (pdwReinstall) store_u32(pdwReinstall, 0u);
    return FALSE;
}

/* ---- Apphelp Details / Dialog / Notification APIs ---- */

static WINAPI BOOL tt_SdbReadApphelpData(HSDB hsdb, TAGREF trApphelp, APPHELP_DATA_ *pData)
{
    if (!pData || !tt_mem_writable(pData, sizeof(APPHELP_DATA_))) return FALSE;
    memset(pData, 0, sizeof(APPHELP_DATA_));
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trApphelp, &pdb, &ti)) return FALSE;
    APPHELP_DATA_ ad{};
    ad.trExe = trApphelp;
    TAGID t = tt_SdbFindFirstTag(pdb, ti, TAG_HTMLHELPID_);
    if (t != TAGID_NULL_) ad.dwHTMLHelpID = tt_SdbReadDWORDTag(pdb, t, 0);
    t = tt_SdbFindFirstTag(pdb, ti, TAG_PROBLEMSEVERITY_);
    if (t != TAGID_NULL_) ad.dwSeverity = tt_SdbReadDWORDTag(pdb, t, 0);
    memcpy(pData, &ad, sizeof(ad));
    return TRUE;
}

static WINAPI BOOL tt_SdbReadApphelpDetailsData(PDB pdb, APPHELP_DATA_ *pData)
{
    if (!pdb || !pData || !tt_mem_writable(pData, sizeof(APPHELP_DATA_))) return FALSE;
    APPHELP_DATA_ ad{};
    memcpy(&ad, pData, sizeof(ad));
    TAGID ti_db = tt_SdbFindFirstTag(pdb, TAGID_ROOT_, TAG_DATABASE_);
    if (ti_db == TAGID_NULL_) return FALSE;
    TAGID ti_ah = tt_SdbFindFirstTag(pdb, ti_db, TAG_APPHELP_);
    while (ti_ah != TAGID_NULL_) {
        TAGID ti_hid = tt_SdbFindFirstTag(pdb, ti_ah, TAG_HTMLHELPID_);
        if (ti_hid != TAGID_NULL_ && tt_SdbReadDWORDTag(pdb, ti_hid, 0) == ad.dwHTMLHelpID) {
            TAGID ti_sev = tt_SdbFindFirstTag(pdb, ti_ah, TAG_PROBLEMSEVERITY_);
            if (ti_sev != TAGID_NULL_) ad.dwSeverity = tt_SdbReadDWORDTag(pdb, ti_sev, ad.dwSeverity);
            memcpy(pData, &ad, sizeof(ad));
            return TRUE;
        }
        ti_ah = tt_SdbFindNextTag(pdb, ti_db, ti_ah);
    }
    return FALSE;
}

static WINAPI PDB tt_SdbOpenApphelpDetailsDatabase(LPCWSTR szPath)
{
    if (!szPath) return nullptr;
    return tt_SdbOpenDatabase(szPath, SDB_PATH_DOS_);
}

static WINAPI PDB tt_SdbOpenApphelpDetailsDatabaseSP(LPCWSTR szPath, DWORD dwSp)
{
    (void)dwSp;
    return tt_SdbOpenApphelpDetailsDatabase(szPath);
}

static WINAPI HANDLE tt_SdbOpenApphelpInformation(const GUID *pguidDB, const GUID *pguidID)
{
    if (!pguidDB || !pguidID) return nullptr;
    GUID gdb{}, gid{};
    if (!read_guid(pguidDB, &gdb) || !read_guid(pguidID, &gid)) return nullptr;
    pthread_mutex_lock(&apphelp_info_lock);
    uintptr_t tok = 0;
    if (tt::try_hash_insert_probe(apphelp_info_handles)) {
        for (uint32_t tries = 0; tries < 0x10000u; tries++) {
            uint32_t id = apphelp_info_next_id++;
            if (!id) id = apphelp_info_next_id++;
            uintptr_t cand = (uintptr_t)(0x41480000u ^ (id & 0xFFFFu));
            if (id > 0xFFFFu) cand = (uintptr_t)(0x42000000u | (id & 0x00FFFFFFu));
            if (cand && apphelp_info_handles.find(cand) == apphelp_info_handles.end()) {
                ApphelpInfoHandle h{};
                h.guid_db = gdb;
                h.guid_id = gid;
                apphelp_info_handles.emplace(cand, std::move(h));
                tok = cand;
                break;
            }
        }
    }
    pthread_mutex_unlock(&apphelp_info_lock);
    return (HANDLE)tok;
}

static WINAPI HANDLE tt_SdbOpenApphelpInformationByID(HSDB hsdb, const GUID *pguidDB, const GUID *pguidID)
{
    HANDLE h = tt_SdbOpenApphelpInformation(pguidDB, pguidID);
    if (h) {
        pthread_mutex_lock(&apphelp_info_lock);
        auto it = apphelp_info_handles.find((uintptr_t)h);
        if (it != apphelp_info_handles.end()) it->second.hsdb = hsdb;
        pthread_mutex_unlock(&apphelp_info_lock);
    }
    return h;
}

static WINAPI BOOL tt_SdbCloseApphelpInformation(HANDLE hApphelpInfo)
{
    if (!hApphelpInfo) return FALSE;
    pthread_mutex_lock(&apphelp_info_lock);
    bool erased = apphelp_info_handles.erase((uintptr_t)hApphelpInfo) > 0;
    pthread_mutex_unlock(&apphelp_info_lock);
    return erased ? TRUE : FALSE;
}

static WINAPI DWORD tt_SdbQueryApphelpInformation(HANDLE hApphelpInfo, DWORD dwClass, void *pBuf, DWORD cbBuf)
{
    (void)dwClass;
    if (!hApphelpInfo) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (cbBuf > 0 && (!pBuf || !tt_mem_writable(pBuf, cbBuf))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    pthread_mutex_lock(&apphelp_info_lock);
    bool valid = apphelp_info_handles.find((uintptr_t)hApphelpInfo) != apphelp_info_handles.end();
    pthread_mutex_unlock(&apphelp_info_lock);
    if (!valid) tt_set_last_error(ERROR_INVALID_HANDLE);
    else tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
    return 0u;
}

static WINAPI HMODULE tt_SdbOpenApphelpResourceFile(LPCWSTR szPath)
{
    std::u16string path;
    if (szPath) {
        if (!read_wstr(szPath, path) || path.empty()) {
            tt_set_last_error(szPath && !probe_wstr(szPath) ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
            return nullptr;
        }
    } else {
        path = u"C:\\Windows\\AppPatch\\apph_sp.sdb";
    }
    typedef HMODULE (WINAPI *lle_t)(LPCWSTR, HANDLE, DWORD);
    static void *slot_;
    auto pLle = (lle_t)tt_cached_builtin(&slot_, "kernel32", "LoadLibraryExW");
    if (!pLle) {
        tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
        return nullptr;
    }
    return pLle((LPCWSTR)path.c_str(), nullptr, 0x00000002u /* LOAD_LIBRARY_AS_DATAFILE */);
}

static WINAPI BOOL tt_SdbCreateHelpCenterURL(LPCWSTR szBase, DWORD dwId, LPWSTR szOut, DWORD cchOut)
{
    if (!szOut || cchOut == 0) return FALSE;
    if (szBase && !probe_wstr(szBase)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    char buf[128];
    snprintf(buf, sizeof(buf), "hcp://services/subsite?node=AppCompat&id=%u", (unsigned)dwId);
    size_t len = strlen(buf);
    if (len + 1 > (size_t)cchOut) return FALSE;
    if (!tt_mem_writable(szOut, (len + 1) * sizeof(WCHAR))) return FALSE;
    for (size_t i = 0; i <= len; i++) {
        WCHAR c = (WCHAR)(unsigned char)buf[i];
        memcpy(szOut + i, &c, sizeof(WCHAR));
    }
    return TRUE;
}

static WINAPI BOOL tt_SdbEscapeApphelpURL(LPCWSTR szUrl, LPWSTR szOut, DWORD cchOut)
{
    if (!szUrl || !szOut || cchOut == 0) return FALSE;
    std::u16string in;
    if (!read_wstr(szUrl, in)) return FALSE;
    std::u16string out;
    out.reserve(in.size());
    static const char hex[] = "0123456789ABCDEF";
    for (char16_t c : in) {
        if ((c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9') ||
            c == u'-' || c == u'_' || c == u'.' || c == u'~' || c == u':' || c == u'/' || c == u'?' || c == u'=' || c == u'&') {
            out.push_back(c);
        } else {
            BYTE b = (BYTE)(c & 0xFFu);
            out.push_back(u'%');
            out.push_back((char16_t)hex[b >> 4]);
            out.push_back((char16_t)hex[b & 0xFu]);
        }
    }
    if (out.size() + 1 > (size_t)cchOut) return FALSE;
    if (!tt_mem_writable(szOut, (out.size() + 1) * sizeof(WCHAR))) return FALSE;
    if (!out.empty()) memcpy(szOut, out.data(), out.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(szOut + out.size(), &nul, sizeof(WCHAR));
    return TRUE;
}

static WINAPI BOOL tt_SdbShowApphelpDialog(APPHELP_DATA_ *pData, HWND hwndParent, BOOL bBlock)
{
    (void)hwndParent;
    if (!pData || !tt_mem_readable(pData, sizeof(APPHELP_DATA_))) {
        tt_set_last_error(pData ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return bBlock ? FALSE : TRUE;
}

static WINAPI BOOL tt_SdbShowApphelpFromQuery(HSDB hsdb, const SDBQUERYRESULT_ *pQuery, HWND hwndParent, DWORD dwFlags)
{
    (void)hwndParent; (void)dwFlags;
    if (hsdb && !sdb_valid_handle(hsdb)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pQuery || !tt_mem_readable(pQuery, sizeof(SDBQUERYRESULT_))) {
        tt_set_last_error(pQuery ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SdbApphelpNotify(const GUID *pguidDB, const GUID *pguidID, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pguidDB || !pguidID) return FALSE;
    GUID g1{}, g2{};
    return (read_guid(pguidDB, &g1) && read_guid(pguidID, &g2)) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbApphelpNotifyEx(const GUID *pguidDB, const GUID *pguidID, DWORD dwFlags, LPCWSTR szExePath)
{
    if (szExePath && !probe_wstr(szExePath)) return FALSE;
    return tt_SdbApphelpNotify(pguidDB, pguidID, dwFlags);
}

/* ---- MSI SDB Helpers ---- */

static WINAPI TAGREF tt_SdbFindFirstMsiPackage(HSDB hsdb, const GUID *pguidPackageId, void *pFindInfo)
{
    (void)hsdb; (void)pFindInfo;
    if (!pguidPackageId) return TAGREF_NULL_;
    GUID g{};
    if (!read_guid(pguidPackageId, &g)) return TAGREF_NULL_;
    return TAGREF_NULL_;
}

static WINAPI TAGREF tt_SdbFindFirstMsiPackage_Str(HSDB hsdb, LPCWSTR szPackageId, void *pFindInfo)
{
    if (!szPackageId) return TAGREF_NULL_;
    GUID g{};
    if (!tt_SdbGUIDFromString(szPackageId, &g)) return TAGREF_NULL_;
    return tt_SdbFindFirstMsiPackage(hsdb, &g, pFindInfo);
}

static WINAPI TAGREF tt_SdbFindNextMsiPackage(HSDB hsdb, void *pFindInfo)
{
    if (!sdb_valid_handle(hsdb)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return TAGREF_NULL_;
    }
    if (!pFindInfo || !tt_mem_writable(pFindInfo, sizeof(DWORD))) {
        tt_set_last_error(pFindInfo ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return TAGREF_NULL_;
    }
    store_u32(pFindInfo, 0);
    return TAGREF_NULL_;
}

static WINAPI BOOL tt_SdbGetMsiPackageInformation(HSDB hsdb, TAGREF trPackage, void *pInfo)
{
    if (!pInfo || !tt_mem_writable(pInfo, sizeof(DWORD))) {
        tt_set_last_error(pInfo ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trPackage, &pdb, &ti)) return FALSE;
    tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_SdbCreateMsiTransformFile(HSDB hsdb, LPCWSTR szFileName, void *pTransformInfo)
{
    if (!sdb_valid_handle(hsdb)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    std::u16string fname;
    if (!szFileName || !read_wstr(szFileName, fname) || fname.empty()) {
        tt_set_last_error(szFileName && !probe_wstr(szFileName) ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!pTransformInfo || !tt_mem_readable(pTransformInfo, sizeof(DWORD))) {
        tt_set_last_error(pTransformInfo ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_SdbEnumMsiTransforms(HSDB hsdb, TAGREF trPackage, TAGREF *ptrTransforms, DWORD *pdwCount)
{
    (void)hsdb; (void)trPackage; (void)ptrTransforms;
    if (!pdwCount || !tt_mem_writable(pdwCount, sizeof(DWORD))) return FALSE;
    store_u32(pdwCount, 0);
    return TRUE;
}

static WINAPI BOOL tt_SdbReadMsiTransformInfo(HSDB hsdb, TAGREF trTransform, void *pInfo)
{
    if (!pInfo || !tt_mem_writable(pInfo, sizeof(DWORD))) {
        tt_set_last_error(pInfo ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PDB pdb = nullptr; TAGID ti = TAGID_NULL_;
    if (!sdb_resolve_tagref(hsdb, trTransform, &pdb, &ti)) return FALSE;
    tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
    return FALSE;
}

/* ---- Misc SDB Helpers ---- */

static WINAPI void tt_SdbGetAppPatchDir(HSDB hsdb, WCHAR *path, DWORD size)
{
    if (hsdb && !sdb_valid_handle(hsdb)) return;
    if (!path || !size) return;
    static const char16_t dir[] = u"C:\\Windows\\AppPatch";
    constexpr size_t len = sizeof(dir) / sizeof(dir[0]) - 1;
    if ((size_t)size <= len) {
        if (!tt_mem_writable(path, sizeof(WCHAR))) return;
        char16_t nul = 0;
        memcpy(path, &nul, sizeof(WCHAR));
        return;
    }
    if (!tt_mem_writable(path, (len + 1) * sizeof(WCHAR))) return;
    memcpy(path, dir, (len + 1) * sizeof(WCHAR));
}

static WINAPI BOOL tt_SdbGetDllPath(HSDB hsdb, TAGREF trShim, LPWSTR szPath, DWORD cchPath)
{
    TAGREF trDll = tt_SdbFindFirstTagRef(hsdb, trShim, TAG_DLLFILE_);
    if (trDll == TAGREF_NULL_) return FALSE;
    return tt_SdbReadStringTagRef(hsdb, trDll, szPath, cchPath);
}

static WINAPI int tt_SdbLoadString(HINSTANCE hInst, UINT uID, LPWSTR lpBuffer, int cchBufferMax)
{
    typedef int (WINAPI *load_str_t)(HINSTANCE, UINT, LPWSTR, int);
    const load_str_t fn = (load_str_t)TT_BL_CACHED("user32", "LoadStringW");
    return fn ? fn(hInst, uID, lpBuffer, cchBufferMax) : 0;
}

static WINAPI BOOL tt_SdbSetImageType(void *pFileInfo, DWORD dwImageType)
{
    (void)pFileInfo; (void)dwImageType;
    return pFileInfo != nullptr ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbGrabMatchingInfo(LPCWSTR szPath, DWORD dwFlags, LPCWSTR szOutputXml)
{
    (void)dwFlags;
    if (!szPath || !szOutputXml) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string in_path, out_path;
    if (!read_wstr(szPath, in_path) || !read_wstr(szOutputXml, out_path)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (in_path.empty() || out_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ATTRINFO_ *attrs = nullptr;
    DWORD cnt = 0;
    if (!tt_SdbGetFileAttributes(szPath, &attrs, &cnt)) return FALSE;
    std::string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<DATABASE>\r\n<EXE>\r\n";
    for (DWORD i = 0; i < cnt; i++) {
        WCHAR line[256] = {};
        if (tt_SdbFormatAttribute(&attrs[i], line, 256)) {
            xml += "  <MATCHING_FILE ";
            for (size_t j = 0; line[j]; j++) xml.push_back((char)(line[j] & 0x7Fu));
            xml += " />\r\n";
        }
    }
    xml += "</EXE>\r\n</DATABASE>\r\n";
    tt_SdbFreeFileAttributes(attrs);
    std::vector<BYTE> bytes(xml.begin(), xml.end());
    return pdb_write_file_to_disk(out_path, bytes) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SdbGrabMatchingInfoEx(LPCWSTR szPath, DWORD dwFlags, LPCWSTR szOutputXml, void *pCallback)
{
    (void)pCallback;
    return tt_SdbGrabMatchingInfo(szPath, dwFlags, szOutputXml);
}

static WINAPI void tt_SdbDumpSearchPathPartCaches(void) {}
static WINAPI BOOL tt_SdbGetShowDebugInfoOption(void) { return g_debug_level != 0 ? TRUE : FALSE; }
static WINAPI DWORD tt_SdbGetShowDebugInfoOptionValue(void) { return g_debug_level; }
static WINAPI BOOL tt_SdbSetApphelpDebugParameters(DWORD dwLevel, DWORD dwUnk)
{
    (void)dwUnk;
    g_debug_level = dwLevel;
    return TRUE;
}

/* ==================================================================
 *  Apphelp Check & Module Data APIs
 * ================================================================== */

static WINAPI BOOL tt_ApphelpCheckShellObject(const GUID *clsid, BOOL shim, ULONGLONG *flags)
{
    (void)shim;
    if (!clsid) {
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return FALSE;
    }
    GUID g = {};
    if (!read_guid(clsid, &g)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (flags) {
        if (!tt_mem_writable(flags, sizeof(ULONGLONG))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        store_u64(flags, 0);
    }
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckRunAppEx(HANDLE FileHandle, void *Unk1, void *Unk2, LPCWSTR ApplicationName,
                                           void *Environment, USHORT ExeType, ULONG *Reason,
                                           void **SdbQueryAppCompatData, ULONG *SdbQueryAppCompatDataSize,
                                           void **SxsData, ULONG *SxsDataSize, ULONG *FusionFlags,
                                           ULONG64 *SomeFlag1, ULONG *SomeFlag2)
{
    (void)Unk1; (void)Unk2; (void)Environment; (void)ExeType;
    bool has_file = (FileHandle != nullptr && FileHandle != INVALID_HANDLE_VALUE);
    if (has_file && !is_valid_file_handle(FileHandle)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    bool has_app = false;
    if (ApplicationName) {
        bool app_empty = false;
        if (!probe_wstr(ApplicationName, &app_empty)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        has_app = !app_empty;
    }
    if (!has_file && !has_app) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    if ((Reason && !tt_mem_writable(Reason, sizeof(ULONG))) ||
        (SdbQueryAppCompatData && !tt_mem_writable(SdbQueryAppCompatData, sizeof(void *))) ||
        (SdbQueryAppCompatDataSize && !tt_mem_writable(SdbQueryAppCompatDataSize, sizeof(ULONG))) ||
        (SxsData && !tt_mem_writable(SxsData, sizeof(void *))) ||
        (SxsDataSize && !tt_mem_writable(SxsDataSize, sizeof(ULONG))) ||
        (FusionFlags && !tt_mem_writable(FusionFlags, sizeof(ULONG))) ||
        (SomeFlag1 && !tt_mem_writable(SomeFlag1, sizeof(ULONG64))) ||
        (SomeFlag2 && !tt_mem_writable(SomeFlag2, sizeof(ULONG)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    if (Reason)                    store_u32(Reason, 0);
    if (SdbQueryAppCompatData)     store_ptr(SdbQueryAppCompatData, nullptr);
    if (SdbQueryAppCompatDataSize) store_u32(SdbQueryAppCompatDataSize, 0);
    if (SxsData)                   store_ptr(SxsData, nullptr);
    if (SxsDataSize)               store_u32(SxsDataSize, 0);
    if (FusionFlags)               store_u32(FusionFlags, 0);
    if (SomeFlag1)                 store_u64(SomeFlag1, 0);
    if (SomeFlag2)                 store_u32(SomeFlag2, 0);
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckRunApp(HANDLE FileHandle, LPCWSTR ApplicationName, void *Environment,
                                         USHORT ExeType, ULONG *Reason, void **SdbQueryAppCompatData,
                                         ULONG *SdbQueryAppCompatDataSize, void **SxsData, ULONG *SxsDataSize,
                                         ULONG *FusionFlags)
{
    return tt_ApphelpCheckRunAppEx(FileHandle, nullptr, nullptr, ApplicationName, Environment, ExeType,
                                   Reason, SdbQueryAppCompatData, SdbQueryAppCompatDataSize,
                                   SxsData, SxsDataSize, FusionFlags, nullptr, nullptr);
}

static WINAPI BOOL tt_ApphelpCheckExe(LPCWSTR szPath, BOOL bSilent, BOOL bUnk, BOOL bNoCache)
{
    (void)bSilent; (void)bUnk; (void)bNoCache;
    if (!szPath) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!probe_wstr(szPath)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckInstallShieldPackage(void *ptr, LPCWSTR path)
{
    (void)ptr;
    if (path && !probe_wstr(path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckMsiPackage(void *ptr, LPCWSTR path, DWORD dwFlags, BOOL bUseModule)
{
    (void)ptr; (void)dwFlags; (void)bUseModule;
    if (path && !probe_wstr(path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_ApphelpFixMsiPackage(const GUID *pguidDB, const GUID *pguidID, LPCWSTR szPath, LPCWSTR szAction, DWORD dwFlags)
{
    (void)dwFlags;
    if (szPath && !probe_wstr(szPath)) return FALSE;
    if (szAction && !probe_wstr(szAction)) return FALSE;
    GUID g{};
    if (pguidDB && !read_guid(pguidDB, &g)) return FALSE;
    if (pguidID && !read_guid(pguidID, &g)) return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_ApphelpFixMsiPackageExe(const GUID *pguidDB, const GUID *pguidID, LPCWSTR szAction, LPWSTR szEnv, DWORD dwSize)
{
    (void)szEnv; (void)dwSize;
    return tt_ApphelpFixMsiPackage(pguidDB, pguidID, nullptr, szAction, 0);
}

static WINAPI BOOL tt_ApphelpGetMsiProperties(LPCWSTR szPath, void *pProps)
{
    if (!szPath || !pProps) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!probe_wstr(szPath) || !tt_mem_writable(pProps, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_ApphelpGetNTVDMInfo(LPCWSTR szPath, LPCWSTR szModule, LPCWSTR szEnv, void *pInfo)
{
    (void)szModule; (void)szEnv; (void)pInfo;
    if (!szPath || !probe_wstr(szPath)) return FALSE;
    return FALSE;
}

static WINAPI BOOL tt_ApphelpParseModuleData(void *pData, DWORD cbData, void *pOut)
{
    if (!pData || cbData == 0 || !pOut) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(pData, cbData) || !tt_mem_writable(pOut, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(ERROR_INVALID_DATA);
    return FALSE;
}

static WINAPI BOOL tt_ApphelpQueryModuleDataEx(LPCWSTR szModule, DWORD dwClass, void *pBuf, DWORD cbBuf, DWORD *pcbOut, DWORD dwFlags)
{
    (void)dwClass; (void)pBuf; (void)cbBuf; (void)dwFlags;
    if (!szModule || !probe_wstr(szModule)) return FALSE;
    if (pcbOut && tt_mem_writable(pcbOut, sizeof(DWORD))) store_u32(pcbOut, 0);
    return FALSE;
}

static WINAPI BOOL tt_ApphelpQueryModuleData(LPCWSTR szModule, DWORD dwClass, void *pBuf, DWORD cbBuf, DWORD *pcbOut)
{
    return tt_ApphelpQueryModuleDataEx(szModule, dwClass, pBuf, cbBuf, pcbOut, 0);
}

static WINAPI BOOL tt_ApphelpUpdateCacheEntry(LPCWSTR szPath, HANDLE hFile, BOOL bSameFile, DWORD dwFlags)
{
    (void)hFile; (void)bSameFile; (void)dwFlags;
    if (szPath && !probe_wstr(szPath)) return FALSE;
    return TRUE;
}

/* ==================================================================
 *  Permanent Compatibility Layers
 * ================================================================== */

static WINAPI BOOL tt_SdbGetPermLayerKeys(LPCWSTR path, LPWSTR layers, DWORD *size, DWORD flags)
{
    if (!path || !size) return FALSE;
    if (!tt_mem_writable(size, sizeof(DWORD))) return FALSE;
    std::u16string exe_path;
    if (!read_wstr(path, exe_path)) return FALSE;
    if (exe_path.empty()) return FALSE;
    if (flags == 0 || (flags & ~(GPLK_USER_ | GPLK_MACHINE_))) return FALSE;

    DWORD saved_gle = tt_get_last_error();
    std::vector<std::u16string> tokens;
    pthread_mutex_lock(&perm_layer_lock);
    if (flags & GPLK_MACHINE_)
        read_perm_layers_hive((HANDLE)(ULONG_PTR)0x80000002, exe_path, tokens);
    if (flags & GPLK_USER_)
        read_perm_layers_hive((HANDLE)(ULONG_PTR)0x80000001, exe_path, tokens);
    pthread_mutex_unlock(&perm_layer_lock);

    if (tokens.empty()) {
        store_u32(size, 0);
        tt_set_last_error(saved_gle);
        return FALSE;
    }

    std::u16string joined = join_layer_tokens(tokens);
    DWORD need = (DWORD)((joined.size() + 1) * sizeof(WCHAR));
    DWORD cap = 0;
    memcpy(&cap, size, sizeof(DWORD));
    if (!layers || cap < need) {
        store_u32(size, need);
        tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return FALSE;
    }
    if (!tt_mem_writable(layers, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    store_u32(size, need);
    memcpy(layers, joined.c_str(), need);
    tt_set_last_error(saved_gle);
    return TRUE;
}

static WINAPI BOOL tt_SdbSetPermLayerKeys(LPCWSTR path, LPCWSTR layers, BOOL machine)
{
    if (!path) return FALSE;
    std::u16string exe_path;
    if (!read_wstr(path, exe_path)) return FALSE;
    if (exe_path.empty()) return FALSE;

    std::vector<std::u16string> tokens;
    if (layers) {
        std::u16string raw_layers;
        if (!read_wstr(layers, raw_layers)) return FALSE;
        split_layer_tokens(raw_layers, tokens);
    }

    DWORD saved_gle = tt_get_last_error();
    pthread_mutex_lock(&perm_layer_lock);
    bool ok = set_perm_layer_keys_locked(exe_path, tokens, machine);
    pthread_mutex_unlock(&perm_layer_lock);
    tt_set_last_error(saved_gle);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SetPermLayerState(LPCWSTR path, LPCWSTR layer, DWORD flags, BOOL machine, BOOL set)
{
    if (!path) return FALSE;
    if (flags & ~PERM_LAYER_VALID_FLAGS_) return FALSE;
    std::u16string exe_path, tok;
    if (!read_wstr(path, exe_path)) return FALSE;
    if (exe_path.empty()) return FALSE;
    if (layer) {
        if (!read_wstr(layer, tok)) return FALSE;
        for (char16_t c : tok) {
            if (is_wspace(c)) return FALSE;
        }
    }
    if (tok.empty() && flags == 0) return FALSE;

    static const struct { DWORD bit; char16_t ch; } signifiers[] = {
        { 0x1u, u'!' }, { 0x2u, u'#' }, { 0x4u, u'~' },
    };

    DWORD saved_gle = tt_get_last_error();
    HANDLE root = machine ? (HANDLE)(ULONG_PTR)0x80000002 : (HANDLE)(ULONG_PTR)0x80000001;
    pthread_mutex_lock(&perm_layer_lock);
    std::vector<std::u16string> tokens;
    read_perm_layers_hive(root, exe_path, tokens);

    auto toggle_token = [&](const std::u16string &t, bool front) -> bool {
        if (set) {
            for (const auto &e : tokens) {
                if (u16_ascii_ieq(e, t)) return true;
            }
            std::u16string tc;
            if (!tt::try_str_reserve(tc, t.size()) || !tt::try_vec_grow(tokens, tokens.size() + 1))
                return false;
            tc.assign(t);
            if (front) tokens.insert(tokens.begin(), std::move(tc));
            else tokens.push_back(std::move(tc));
        } else {
            tokens.erase(std::remove_if(tokens.begin(), tokens.end(),
                [&](const std::u16string &e) { return u16_ascii_ieq(e, t); }), tokens.end());
        }
        return true;
    };

    bool tok_ok = true;
    for (const auto &sg : signifiers) {
        if ((flags & sg.bit) && !toggle_token(std::u16string(1, sg.ch), true)) { tok_ok = false; break; }
    }
    if (tok_ok && !tok.empty() && !toggle_token(tok, false)) tok_ok = false;

    bool ok = tok_ok && set_perm_layer_keys_locked(exe_path, tokens, machine);
    pthread_mutex_unlock(&perm_layer_lock);
    tt_set_last_error(saved_gle);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_AllowPermLayer(LPCWSTR path)
{
    if (!path) return FALSE;
    std::u16string p;
    if (!read_wstr(path, p) || p.empty()) return FALSE;
    /* Disallow network/UNC paths starting with \\ per Windows AppCompat rules */
    if (p.size() >= 2 && p[0] == u'\\' && p[1] == u'\\') return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_GetPermLayers(LPCWSTR path, LPWSTR layers, DWORD *size, DWORD flags)
{
    return tt_SdbGetPermLayerKeys(path, layers, size, flags ? flags : (GPLK_USER_ | GPLK_MACHINE_));
}

static WINAPI BOOL tt_SetPermLayers(LPCWSTR path, LPCWSTR layers, BOOL machine)
{
    return tt_SdbSetPermLayerKeys(path, layers, machine);
}

/* ==================================================================
 *  Shim Engine (SE_*) & Cache Management
 * ================================================================== */

static WINAPI BOOL tt_SE_InstallBeforeInit(const void *pImageName, void *pAppCompatData)
{
    if (pImageName && !tt_mem_readable(pImageName, sizeof(UNICODE_STRING))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (pAppCompatData && !tt_mem_readable(pAppCompatData, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    pthread_mutex_lock(&se_lock);
    g_se_init_phase = 1;
    pthread_mutex_unlock(&se_lock);
    return TRUE;
}

static WINAPI BOOL tt_SE_InstallAfterInit(const void *pImageName, void *pAppCompatData)
{
    if (pImageName && !tt_mem_readable(pImageName, sizeof(UNICODE_STRING))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (pAppCompatData && !tt_mem_readable(pAppCompatData, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    pthread_mutex_lock(&se_lock);
    g_se_init_phase = 2;
    pthread_mutex_unlock(&se_lock);
    return TRUE;
}

static WINAPI void tt_SE_DllLoaded(void *pLdrEntry)
{
    if (!pLdrEntry || !tt_mem_readable(pLdrEntry, sizeof(void *))) return;
    pthread_mutex_lock(&se_lock);
    g_se_loaded_entries.put(pLdrEntry, 1, 4096);
    pthread_mutex_unlock(&se_lock);
}
static WINAPI void tt_SE_DllUnloaded(void *pLdrEntry)
{
    if (!pLdrEntry) return;
    pthread_mutex_lock(&se_lock);
    g_se_loaded_entries.erase(pLdrEntry);
    pthread_mutex_unlock(&se_lock);
}
static WINAPI void tt_SE_LdrEntryRemoved(void *pLdrEntry)
{
    if (!pLdrEntry) return;
    pthread_mutex_lock(&se_lock);
    g_se_loaded_entries.erase(pLdrEntry);
    pthread_mutex_unlock(&se_lock);
}
static WINAPI void tt_SE_ProcessDying(void) {}

static WINAPI void *tt_SE_GetProcAddressLoad(void *pModule, const char *szProcName, void *pOrigProc)
{
    (void)pModule; (void)szProcName;
    return pOrigProc;
}

static WINAPI void *tt_SE_GetHookAPIs(LPCSTR szCommandLine, LPCWSTR szDllName, DWORD *pdwHookCount)
{
    (void)szCommandLine; (void)szDllName;
    if (pdwHookCount && tt_mem_writable(pdwHookCount, sizeof(DWORD))) store_u32(pdwHookCount, 0);
    return nullptr;
}

static WINAPI DWORD tt_SE_GetShimCount(void)
{
    pthread_mutex_lock(&se_lock);
    DWORD v = g_se_shim_count;
    pthread_mutex_unlock(&se_lock);
    return v;
}

static WINAPI DWORD tt_SE_GetMaxShimCount(void)
{
    pthread_mutex_lock(&se_lock);
    DWORD v = g_se_max_shim_count;
    pthread_mutex_unlock(&se_lock);
    return v;
}

static WINAPI BOOL tt_SE_IsShimDll(void *pBase)
{
    if (!pBase || !tt_mem_readable(pBase, 2)) {
        tt_set_last_error(pBase ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&se_lock);
    bool is_shim = g_se_shim_dlls.find(pBase) != g_se_shim_dlls.end();
    pthread_mutex_unlock(&se_lock);
    return is_shim ? TRUE : FALSE;
}

extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);

static CDECL BOOL tt_ShimDbgPrint(DWORD level, LPCSTR fn, LPCSTR fmt, ...)
{
    if (!fmt) return FALSE;
    std::string fn_buf;
    if (fn && !tt_peek_guest_astr(fn, fn_buf)) return FALSE;
    char msg[512] = {};
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = tt_dbg_vsnprintf(msg, sizeof(msg), fmt, (const void *)ap);
    tt_va_end(ap);
    if (r == -3) return FALSE;
    msg[sizeof(msg) - 1] = '\0';
    pthread_mutex_lock(&se_lock);
    DWORD dbg_lvl = g_debug_level;
    pthread_mutex_unlock(&se_lock);
    if (level <= dbg_lvl || dbg_lvl > 0)
        TT_TRACE("apphelp[L%u] %s: %s\n", (unsigned)level, fn_buf.c_str(), msg);
    return TRUE;
}

static WINAPI BOOL tt_ShimDumpCache(HWND hwnd, HINSTANCE hinst, LPCSTR cmdline, int show)
{
    if (cmdline && !tt_mem_readable(cmdline, 1)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    size_t hcnt = 0, mcnt = 0;
    pthread_mutex_lock(&sdb_lock);
    hcnt = sdb_handles.size();
    for (const auto &kv : sdb_handles) mcnt += kv.second.active_matches.size();
    pthread_mutex_unlock(&sdb_lock);
    TT_TRACE("apphelp: ShimDumpCache(%p, %p, %d): %zu handles, %zu matches\n",
             hwnd, hinst, show, hcnt, mcnt);
    return TRUE;
}

static WINAPI BOOL tt_ShimFlushCache(HWND hwnd, HINSTANCE hinst, LPCSTR cmdline, int show)
{
    (void)hwnd; (void)hinst; (void)cmdline; (void)show;
    pthread_mutex_lock(&sdb_lock);
    for (auto &kv : sdb_handles) kv.second.active_matches.clear();
    pthread_mutex_unlock(&sdb_lock);
    TT_TRACE("apphelp: ShimFlushCache(%p, %p, %p, %d)\n", hwnd, hinst, cmdline, show);
    return TRUE;
}

TT_EXPORTS("apphelp", apphelp_sdb,
    TT_X(AllowPermLayer),
    TT_X(ApphelpCheckExe),
    TT_X(ApphelpCheckInstallShieldPackage),
    TT_X(ApphelpCheckMsiPackage),
    TT_X(ApphelpCheckRunApp),
    TT_X(ApphelpCheckRunAppEx),
    TT_X(ApphelpCheckShellObject),
    TT_X(ApphelpCreateAppcompatData),
    TT_X(ApphelpFixMsiPackage),
    TT_X(ApphelpFixMsiPackageExe),
    TT_X(ApphelpFreeFileAttributes),
    TT_X(ApphelpGetFileAttributes),
    TT_X(ApphelpGetMsiProperties),
    TT_X(ApphelpGetNTVDMInfo),
    TT_X(ApphelpParseModuleData),
    TT_X(ApphelpQueryModuleData),
    TT_X(ApphelpQueryModuleDataEx),
    TT_X(ApphelpUpdateCacheEntry),
    TT_X(GetPermLayers),
    TT_X(SE_DllLoaded),
    TT_X(SE_DllUnloaded),
    TT_X(SE_GetHookAPIs),
    TT_X(SE_GetMaxShimCount),
    TT_X(SE_GetProcAddressLoad),
    TT_X(SE_GetShimCount),
    TT_X(SE_InstallAfterInit),
    TT_X(SE_InstallBeforeInit),
    TT_X(SE_IsShimDll),
    TT_X(SE_LdrEntryRemoved),
    TT_X(SE_ProcessDying),
    TT_X(SdbAddLayerTagRefToQuery),
    TT_X(SdbApphelpNotify),
    TT_X(SdbApphelpNotifyEx),
    { "SdbApphelpNotifyExSdbApphelpNotifyEx", (void *)tt_SdbApphelpNotifyEx },
    TT_X(SdbBeginWriteListTag),
    TT_X(SdbBuildCompatEnvVariables),
    TT_X(SdbCloseApphelpInformation),
    TT_X(SdbCloseDatabase),
    TT_X(SdbCloseDatabaseWrite),
    TT_X(SdbCloseLocalDatabase),
    TT_X(SdbCommitIndexes),
    TT_X(SdbCreateDatabase),
    TT_X(SdbCreateHelpCenterURL),
    TT_X(SdbCreateMsiTransformFile),
    TT_X(SdbDeclareIndex),
    TT_X(SdbDumpSearchPathPartCaches),
    TT_X(SdbEndWriteListTag),
    TT_X(SdbEnumMsiTransforms),
    TT_X(SdbEscapeApphelpURL),
    TT_X(SdbFindFirstDWORDIndexedTag),
    TT_X(SdbFindFirstMsiPackage),
    TT_X(SdbFindFirstMsiPackage_Str),
    TT_X(SdbFindFirstNamedTag),
    TT_X(SdbFindFirstStringIndexedTag),
    TT_X(SdbFindFirstTag),
    TT_X(SdbFindFirstTagRef),
    TT_X(SdbFindNextDWORDIndexedTag),
    TT_X(SdbFindNextMsiPackage),
    TT_X(SdbFindNextStringIndexedTag),
    TT_X(SdbFindNextTag),
    TT_X(SdbFindNextTagRef),
    TT_X(SdbFormatAttribute),
    TT_X(SdbFreeDatabaseInformation),
    TT_X(SdbFreeFileAttributes),
    TT_X(SdbFreeFileInfo),
    TT_X(SdbFreeFlagInfo),
    TT_X(SdbGUIDFromString),
    TT_X(SdbGUIDToString),
    TT_X(SdbGetAppCompatDataSize),
    TT_X(SdbGetAppPatchDir),
    TT_X(SdbGetBinaryTagData),
    TT_X(SdbGetDatabaseID),
    TT_X(SdbGetDatabaseInformation),
    TT_X(SdbGetDatabaseInformationByName),
    TT_X(SdbGetDatabaseMatch),
    TT_X(SdbGetDatabaseVersion),
    TT_X(SdbGetDllPath),
    TT_X(SdbGetEntryFlags),
    TT_X(SdbGetFileAttributes),
    TT_X(SdbGetFileImageType),
    TT_X(SdbGetFileImageTypeEx),
    TT_X(SdbGetFileInfo),
    TT_X(SdbGetFirstChild),
    TT_X(SdbGetIndex),
    TT_X(SdbGetItemFromItemRef),
    TT_X(SdbGetLayerName),
    TT_X(SdbGetLayerTagRef),
    TT_X(SdbGetLocalPDB),
    TT_X(SdbGetMatchingExe),
    TT_X(SdbGetMsiPackageInformation),
    TT_X(SdbGetNamedLayer),
    TT_X(SdbGetNextChild),
    TT_X(SdbGetNthUserSdb),
    TT_X(SdbGetPermLayerKeys),
    TT_X(SdbGetShowDebugInfoOption),
    TT_X(SdbGetShowDebugInfoOptionValue),
    TT_X(SdbGetStandardDatabaseGUID),
    TT_X(SdbGetStringTagPtr),
    TT_X(SdbGetTagDataSize),
    TT_X(SdbGetTagFromTagID),
    TT_X(SdbGrabMatchingInfo),
    TT_X(SdbGrabMatchingInfoEx),
    TT_X(SdbInitDatabase),
    TT_X(SdbInitDatabaseEx),
    TT_X(SdbIsNullGUID),
    TT_X(SdbIsStandardDatabase),
    TT_X(SdbIsTagrefFromLocalDB),
    TT_X(SdbIsTagrefFromMainDB),
    TT_X(SdbLoadString),
    TT_X(SdbMakeIndexKeyFromString),
    TT_X(SdbOpenApphelpDetailsDatabase),
    TT_X(SdbOpenApphelpDetailsDatabaseSP),
    TT_X(SdbOpenApphelpInformation),
    TT_X(SdbOpenApphelpInformationByID),
    TT_X(SdbOpenApphelpResourceFile),
    TT_X(SdbOpenDatabase),
    TT_X(SdbOpenDbFromGuid),
    TT_X(SdbOpenLocalDatabase),
    TT_X(SdbPackAppCompatData),
    TT_X(SdbQueryApphelpInformation),
    TT_X(SdbQueryBlockUpgrade),
    TT_X(SdbQueryContext),
    TT_X(SdbQueryData),
    TT_X(SdbQueryDataEx),
    TT_X(SdbQueryDataExTagID),
    TT_X(SdbQueryFlagInfo),
    TT_X(SdbQueryName),
    TT_X(SdbQueryReinstallUpgrade),
    TT_X(SdbReadApphelpData),
    TT_X(SdbReadApphelpDetailsData),
    TT_X(SdbReadBYTETag),
    TT_X(SdbReadBYTETagRef),
    TT_X(SdbReadBinaryTag),
    TT_X(SdbReadBinaryTagRef),
    TT_X(SdbReadDWORDTag),
    TT_X(SdbReadDWORDTagRef),
    TT_X(SdbReadEntryInformation),
    TT_X(SdbReadMsiTransformInfo),
    TT_X(SdbReadPatchBits),
    TT_X(SdbReadQWORDTag),
    TT_X(SdbReadQWORDTagRef),
    TT_X(SdbReadStringTag),
    TT_X(SdbReadStringTagRef),
    TT_X(SdbReadWORDTag),
    TT_X(SdbReadWORDTagRef),
    TT_X(SdbRegisterDatabase),
    TT_X(SdbReleaseDatabase),
    TT_X(SdbReleaseMatchingExe),
    TT_X(SdbResolveDatabase),
    TT_X(SdbSetApphelpDebugParameters),
    TT_X(SdbSetEntryFlags),
    TT_X(SdbSetImageType),
    TT_X(SdbSetPermLayerKeys),
    TT_X(SdbShowApphelpDialog),
    TT_X(SdbShowApphelpFromQuery),
    TT_X(SdbStartIndexing),
    TT_X(SdbStopIndexing),
    TT_X(SdbStringDuplicate),
    TT_X(SdbStringReplace),
    TT_X(SdbStringReplaceArray),
    TT_X(SdbTagIDToTagRef),
    TT_X(SdbTagRefToTagID),
    TT_X(SdbTagToString),
    TT_X(SdbUnpackAppCompatData),
    TT_X(SdbUnregisterDatabase),
    TT_X(SdbWriteBYTETag),
    TT_X(SdbWriteBinaryTag),
    TT_X(SdbWriteBinaryTagFromFile),
    TT_X(SdbWriteDWORDTag),
    TT_X(SdbWriteNULLTag),
    TT_X(SdbWriteQWORDTag),
    TT_X(SdbWriteStringRefTag),
    TT_X(SdbWriteStringTag),
    TT_X(SdbWriteStringTagDirect),
    TT_X(SdbWriteWORDTag),
    TT_X(SetPermLayerState),
    TT_X(SetPermLayers),
    TT_X(ShimDbgPrint),
    TT_X(ShimDumpCache),
    TT_X(ShimFlushCache))
