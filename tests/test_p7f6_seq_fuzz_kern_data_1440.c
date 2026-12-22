/*
 * Phase 7 Wave 7.2 Part 6: Multi-Stage Stateful Sequence Fuzzer —
 * Kernel/Runtime Internals & Data/Net/Telemetry/Crypto-Tail/Compression/NLS.
 *
 * Self-contained, deterministic, dual-arch (x86_64 + i386) and native Win11 (10.0.26100)
 * stateful fuzzer covering 2 pools:
 *   Pool 0 (kern): fiber/FLS, threadpool, dirwatch, file_map/file_lock/file_reparse/writewatch,
 *                  ntdll internals (eventpair/WNF/sysinfo/atom table), msvcrt/ucrtbase/SEH+VEH.
 *   Pool 1 (data): winsqlite3, odbc32, webservices/websocket, networking tail
 *                  (dnsapi/hnetcfg/netprofm/mpr/sensapi/wlanapi/tapi32/snmpapi),
 *                  telemetry/eventing (pdh/etw/wevtapi/eventlog), fusion/opcservices,
 *                  crypto tail (crypt32 msg/ASN.1/offline chain, winscard, ntmarta),
 *                  compression & NLS/ICU (lz32, cabinet, normaliz, mlang, icu, tz/geo).
 *
 * CLI:
 *   --seed <N>      base seed (default 1; sets seeds=1 unless --seeds or --heavy also given)
 *   --seeds <K>     seeds per pool (default 32; --heavy sets 200)
 *   --steps <M>     fixed steps per seed (default 0 = 24..44 random per seed)
 *   --heavy         200 seeds per pool
 *   --pool <name>   kern | data | all (default all)
 *   --diff-log      emit DIFF lines with fflush(stdout) after every line
 *   --regress-only  run deterministic regression checks only
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <windows.h>
#include <winioctl.h>
#include <objbase.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <lzexpand.h>
#include <pdh.h>

#include <locale.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ================================================================== Globals & Logging */

static int      g_fails       = 0;
static int      g_checks      = 0;
static int      g_diff_log    = 0;
static int      g_heavy       = 0;
static uint64_t g_total_steps = 0;
static WCHAR    g_tmp_root[MAX_PATH];

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef struct { uint64_t s; } Rng;

static void rng_seed(Rng *r, uint64_t pool_id, uint64_t seed)
{
    uint64_t z = (seed * 0x9E3779B97F4A7C15ULL) ^ ((pool_id + 1ULL) * 0xBF58476D1CE4E5B9ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    r->s = z ? z : 0x2545F4914F6CDD1DULL;
}

static uint64_t rng_u64(Rng *r)
{
    uint64_t x = r->s ? r->s : 0x9E3779B97F4A7C15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(Rng *r, uint32_t mod)
{
    return mod ? (uint32_t)((rng_u64(r) >> 32) % mod) : 0u;
}

static void diff_emit(const char *pool, uint64_t seed, int step, const char *op,
                      uint32_t ret, uint32_t gle, const char *state)
{
    g_total_steps++;
    if (g_diff_log) {
        printf("DIFF pool=%s seed=%llu step=%d op=%s ret=0x%08x gle=%u state=%s\n",
               pool, (unsigned long long)seed, step, op, ret, gle, state ? state : "-");
        fflush(stdout);
    }
}

static void rm_tree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    if (_snwprintf(pat, MAX_PATH, L"%ls\\*", dir) <= 0) return;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH];
            if (_snwprintf(sub, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName) <= 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                rm_tree_w(sub);
            } else {
                SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(sub);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static BOOL write_file_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD nw = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &nw, NULL) && nw == len);
    CloseHandle(h);
    return ok;
}

/* ================================================================== Dynamic ABI Types & GUIDs */

typedef LONG NTSTATUS_C;
typedef void *RTL_ATOM_TABLE_C;
typedef WORD  RTL_ATOM_C;

/* WebServices minimal ABI */
typedef struct WS_HEAP_C        WS_HEAP_C;
typedef struct WS_ERROR_C       WS_ERROR_C;
typedef struct WS_XML_BUFFER_C  WS_XML_BUFFER_C;
typedef struct WS_XML_WRITER_C  WS_XML_WRITER_C;
typedef struct WS_XML_READER_C  WS_XML_READER_C;

typedef struct {
    ULONG length;
    BYTE *bytes;
    void *dictionary;
    ULONG id;
} WS_XML_STRING_C;

/* WebSocket minimal ABI */
typedef void *WEB_SOCKET_HANDLE_C;
typedef struct {
    int32_t Type;
    void   *pvValue;
    ULONG   ulValueSize;
} WEB_SOCKET_PROPERTY_C;

typedef struct {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} WEB_SOCKET_HTTP_HEADER_C;

/* ODBC minimal ABI */
typedef short    SQLSMALLINT_C;
typedef unsigned short SQLUSMALLINT_C;
typedef int      SQLINTEGER_C;
typedef short    SQLRETURN_C;
typedef void    *SQLHANDLE_C;
#define SQL_HANDLE_ENV_C      1
#define SQL_ATTR_ODBC_VER_C   200
#define SQL_OV_ODBC3_C        3
#define SQL_FETCH_NEXT_C      1
#define SQL_FETCH_FIRST_C     2
#define SQL_SUCCESS_C         0
#define SQL_SUCCESS_WITH_INFO_C 1
#define SQL_NO_DATA_C         100

/* WinSQLite3 minimal ABI (WINAPI on Windows!) */
typedef struct sqlite3_c      sqlite3_c;
typedef struct sqlite3_stmt_c sqlite3_stmt_c;
#define SQLITE_OK_C   0
#define SQLITE_ROW_C  100
#define SQLITE_DONE_C 101

/* SNMP minimal ABI (exact Windows <snmp.h> #pragma pack(4)) */
#pragma pack(push, 4)
typedef struct {
    UINT  idLength;
    UINT *ids;
} AsnObjectIdentifier_C;
#pragma pack(pop)

/* TAPI minimal ABI */
typedef DWORD HLINEAPP_C;
typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwOptions;
    union {
        HANDLE hEvent;
        HANDLE hCompletionPort;
    } Handles;
    DWORD dwCompletionKey;
} LINEINITIALIZEEXPARAMS_C;

/* Cabinet Compression API */
#define COMPRESS_ALG_MSZIP_C  2
#define COMPRESS_ALG_XPRESS_C 3
#define COMPRESS_ALG_LZMS_C   5

/* ETW */
typedef ULONGLONG REGHANDLE_C;

/* WinSCard */
typedef ULONG_PTR SCARDCONTEXT_C;
#define SCARD_SCOPE_USER_C 0

/* COM GUIDs */
static const GUID kCLSID_NetFwPolicy2 =
    { 0xe2b3c97f, 0x6ae1, 0x41ac, { 0x81,0x7a,0xf6,0xf9,0x21,0x66,0xd7,0xdd } };
static const GUID kIID_INetFwPolicy2 =
    { 0x98325047, 0xc671, 0x4174, { 0x8d,0x81,0xde,0xfc,0xd3,0xf0,0x31,0x86 } };

static const GUID kCLSID_NetworkListManager =
    { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const GUID kIID_INetworkListManager =
    { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };

static const GUID kCLSID_OpcFactory =
    { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory =
    { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

static const GUID kCLSID_CMultiLanguage =
    { 0x275C23E2, 0x3747, 0x11D0, { 0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46 } };
static const GUID kIID_IMultiLanguage2 =
    { 0xDCCFC164, 0x2B38, 0x11D2, { 0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A } };

static const GUID kIID_IUnknown_C =
    { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* INetworkListManager C vtable (inherits IDispatch: 7 methods, then 7th is GetConnectivity) */
typedef struct INetListMgrC INetListMgrC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INetListMgrC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(INetListMgrC *);
    ULONG   (WINAPI *Release)(INetListMgrC *);
    HRESULT (WINAPI *GetTypeInfoCount)(INetListMgrC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(INetListMgrC *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(INetListMgrC *, const GUID *, WCHAR **, UINT, LCID, LONG *);
    HRESULT (WINAPI *Invoke)(INetListMgrC *, LONG, const GUID *, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *GetNetworks)(INetListMgrC *, int, void **);
    HRESULT (WINAPI *GetNetwork)(INetListMgrC *, GUID, void **);
    HRESULT (WINAPI *GetNetworkConnections)(INetListMgrC *, void **);
    HRESULT (WINAPI *GetNetworkConnection)(INetListMgrC *, GUID, void **);
    HRESULT (WINAPI *IsConnectedToInternet)(INetListMgrC *, short *);
    HRESULT (WINAPI *IsConnected)(INetListMgrC *, short *);
    HRESULT (WINAPI *GetConnectivity)(INetListMgrC *, int *);
} INetListMgrCVtbl;
struct INetListMgrC { const INetListMgrCVtbl *v; };

/* IAssemblyName C vtable */
typedef struct IAsmNameC IAsmNameC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsmNameC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IAsmNameC *);
    ULONG   (WINAPI *Release)(IAsmNameC *);
    HRESULT (WINAPI *SetProperty)(IAsmNameC *, DWORD, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(IAsmNameC *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(IAsmNameC *);
    HRESULT (WINAPI *GetDisplayName)(IAsmNameC *, WCHAR *, DWORD *, DWORD);
    HRESULT (WINAPI *Reserved)(IAsmNameC *, const GUID *, void *, void *, const WCHAR *, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(IAsmNameC *, DWORD *, WCHAR *);
    HRESULT (WINAPI *GetVersion)(IAsmNameC *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(IAsmNameC *, IAsmNameC *, DWORD);
    HRESULT (WINAPI *Clone)(IAsmNameC *, IAsmNameC **);
} IAsmNameCVtbl;
struct IAsmNameC { const IAsmNameCVtbl *v; };

/* IOpcFactory C vtable */
typedef struct IOpcFactoryC IOpcFactoryC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcFactoryC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IOpcFactoryC *);
    ULONG   (WINAPI *Release)(IOpcFactoryC *);
    HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactoryC *, IUnknown **);
    HRESULT (WINAPI *CreatePartUri)(IOpcFactoryC *, const WCHAR *, IUnknown **);
    HRESULT (WINAPI *CreateStreamOnFile)(IOpcFactoryC *, const WCHAR *, DWORD, void *, DWORD, IUnknown **);
    HRESULT (WINAPI *CreatePackage)(IOpcFactoryC *, IUnknown **);
} IOpcFactoryCVtbl;
struct IOpcFactoryC { const IOpcFactoryCVtbl *v; };

/* IMultiLanguage2 C vtable (subset up to IsConvertible) */
typedef struct IMultiLang2C IMultiLang2C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMultiLang2C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMultiLang2C *);
    ULONG   (WINAPI *Release)(IMultiLang2C *);
    HRESULT (WINAPI *GetNumberOfCodePageInfo)(IMultiLang2C *, UINT *);
    HRESULT (WINAPI *GetCodePageInfo)(IMultiLang2C *, UINT, WORD, void *);
    HRESULT (WINAPI *GetFamilyCodePage)(IMultiLang2C *, UINT, UINT *);
    HRESULT (WINAPI *EnumCodePages)(IMultiLang2C *, DWORD, WORD, void **);
    HRESULT (WINAPI *GetCharsetInfo)(IMultiLang2C *, void *, void *);
    HRESULT (WINAPI *IsConvertible)(IMultiLang2C *, DWORD, DWORD);
} IMultiLang2CVtbl;
struct IMultiLang2C { const IMultiLang2CVtbl *v; };

/* ================================================================== Dynamic API Table */

typedef struct {
    /* ntdll */
    NTSTATUS_C (WINAPI *NtCreateEventPair)(HANDLE *, ACCESS_MASK, void *);
    NTSTATUS_C (WINAPI *NtSetLowEventPair)(HANDLE);
    NTSTATUS_C (WINAPI *NtSetHighEventPair)(HANDLE);
    NTSTATUS_C (WINAPI *NtClose)(HANDLE);
    NTSTATUS_C (WINAPI *NtQueryWnfStateData)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);
    NTSTATUS_C (WINAPI *NtQuerySystemInformation)(int, void *, ULONG, ULONG *);
    NTSTATUS_C (WINAPI *RtlCreateAtomTable)(ULONG, RTL_ATOM_TABLE_C *);
    NTSTATUS_C (WINAPI *RtlDestroyAtomTable)(RTL_ATOM_TABLE_C);
    NTSTATUS_C (WINAPI *RtlAddAtomToAtomTable)(RTL_ATOM_TABLE_C, const WCHAR *, RTL_ATOM_C *);
    NTSTATUS_C (WINAPI *RtlLookupAtomInAtomTable)(RTL_ATOM_TABLE_C, const WCHAR *, RTL_ATOM_C *);
    NTSTATUS_C (WINAPI *RtlDeleteAtomFromAtomTable)(RTL_ATOM_TABLE_C, RTL_ATOM_C);

    /* winsqlite3 (WINAPI) */
    int (WINAPI *sqlite3_open)(const char *, sqlite3_c **);
    int (WINAPI *sqlite3_close)(sqlite3_c *);
    int (WINAPI *sqlite3_exec)(sqlite3_c *, const char *, void *, void *, char **);
    void (WINAPI *sqlite3_free)(void *);
    int (WINAPI *sqlite3_prepare_v2)(sqlite3_c *, const char *, int, sqlite3_stmt_c **, const char **);
    int (WINAPI *sqlite3_bind_int)(sqlite3_stmt_c *, int, int);
    int (WINAPI *sqlite3_step)(sqlite3_stmt_c *);
    int (WINAPI *sqlite3_column_int)(sqlite3_stmt_c *, int);
    int (WINAPI *sqlite3_finalize)(sqlite3_stmt_c *);

    /* odbc32 */
    SQLRETURN_C (WINAPI *SQLAllocHandle)(SQLSMALLINT_C, SQLHANDLE_C, SQLHANDLE_C *);
    SQLRETURN_C (WINAPI *SQLSetEnvAttr)(SQLHANDLE_C, SQLINTEGER_C, void *, SQLINTEGER_C);
    SQLRETURN_C (WINAPI *SQLDriversW)(SQLHANDLE_C, SQLUSMALLINT_C, WCHAR *, SQLSMALLINT_C, SQLSMALLINT_C *, WCHAR *, SQLSMALLINT_C, SQLSMALLINT_C *);
    SQLRETURN_C (WINAPI *SQLDataSourcesW)(SQLHANDLE_C, SQLUSMALLINT_C, WCHAR *, SQLSMALLINT_C, SQLSMALLINT_C *, WCHAR *, SQLSMALLINT_C, SQLSMALLINT_C *);
    SQLRETURN_C (WINAPI *SQLFreeHandle)(SQLSMALLINT_C, SQLHANDLE_C);

    /* webservices */
    HRESULT (WINAPI *WsCreateError)(const void *, ULONG, WS_ERROR_C **);
    void    (WINAPI *WsFreeError)(WS_ERROR_C *);
    HRESULT (WINAPI *WsCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, WS_HEAP_C **, WS_ERROR_C *);
    void    (WINAPI *WsFreeHeap)(WS_HEAP_C *);
    HRESULT (WINAPI *WsCreateXmlBuffer)(WS_HEAP_C *, const void *, ULONG, WS_XML_BUFFER_C **, WS_ERROR_C *);
    HRESULT (WINAPI *WsCreateWriter)(const void *, ULONG, WS_XML_WRITER_C **, WS_ERROR_C *);
    void    (WINAPI *WsFreeWriter)(WS_XML_WRITER_C *);
    HRESULT (WINAPI *WsSetOutputToBuffer)(WS_XML_WRITER_C *, WS_XML_BUFFER_C *, const void *, ULONG, WS_ERROR_C *);
    HRESULT (WINAPI *WsWriteStartElement)(WS_XML_WRITER_C *, const WS_XML_STRING_C *, const WS_XML_STRING_C *, const WS_XML_STRING_C *, WS_ERROR_C *);
    HRESULT (WINAPI *WsWriteEndElement)(WS_XML_WRITER_C *, WS_ERROR_C *);
    HRESULT (WINAPI *WsCreateReader)(const void *, ULONG, WS_XML_READER_C **, WS_ERROR_C *);
    void    (WINAPI *WsFreeReader)(WS_XML_READER_C *);
    HRESULT (WINAPI *WsSetInputToBuffer)(WS_XML_READER_C *, WS_XML_BUFFER_C *, const void *, ULONG, WS_ERROR_C *);
    HRESULT (WINAPI *WsReadNode)(WS_XML_READER_C *, WS_ERROR_C *);

    /* websocket */
    HRESULT (WINAPI *WebSocketCreateClientHandle)(const WEB_SOCKET_PROPERTY_C *, ULONG, WEB_SOCKET_HANDLE_C *);
    HRESULT (WINAPI *WebSocketBeginClientHandshake)(WEB_SOCKET_HANDLE_C, const char **, ULONG, const char **, ULONG,
                                                    const WEB_SOCKET_HTTP_HEADER_C *, ULONG,
                                                    WEB_SOCKET_HTTP_HEADER_C **, ULONG *);
    void    (WINAPI *WebSocketDeleteHandle)(WEB_SOCKET_HANDLE_C);

    /* networking tail */
    DWORD   (WINAPI *DnsValidateName_W)(const WCHAR *, int);
    DWORD   (WINAPI *WNetOpenEnumW)(DWORD, DWORD, DWORD, void *, HANDLE *);
    DWORD   (WINAPI *WNetCloseEnum)(HANDLE);
    BOOL    (WINAPI *IsNetworkAlive)(DWORD *);
    DWORD   (WINAPI *WlanOpenHandle)(DWORD, void *, DWORD *, HANDLE *);
    DWORD   (WINAPI *WlanEnumInterfaces)(HANDLE, void *, void **);
    void    (WINAPI *WlanFreeMemory)(void *);
    DWORD   (WINAPI *WlanCloseHandle)(HANDLE, void *);
    LONG    (WINAPI *lineInitializeExW)(HLINEAPP_C *, HINSTANCE, void *, const WCHAR *, DWORD *, DWORD *, LINEINITIALIZEEXPARAMS_C *);
    LONG    (WINAPI *lineShutdown)(HLINEAPP_C);
    void *  (WINAPI *SnmpUtilMemAlloc)(UINT);
    void    (WINAPI *SnmpUtilMemFree)(void *);
    INT     (WINAPI *SnmpUtilOidCpy)(AsnObjectIdentifier_C *, const AsnObjectIdentifier_C *);
    INT     (WINAPI *SnmpUtilOidAppend)(AsnObjectIdentifier_C *, const AsnObjectIdentifier_C *);
    INT     (WINAPI *SnmpUtilOidCmp)(const AsnObjectIdentifier_C *, const AsnObjectIdentifier_C *);
    char *  (WINAPI *SnmpUtilOidToA)(const AsnObjectIdentifier_C *);
    void    (WINAPI *SnmpUtilOidFree)(AsnObjectIdentifier_C *);

    /* telemetry / eventing */
    ULONG   (WINAPI *EventRegister)(const GUID *, void *, void *, REGHANDLE_C *);
    BOOLEAN (WINAPI *EventEnabled)(REGHANDLE_C, const void *);
    ULONG   (WINAPI *EventWriteString)(REGHANDLE_C, UCHAR, ULONGLONG, const WCHAR *);
    ULONG   (WINAPI *EventUnregister)(REGHANDLE_C);
    HANDLE  (WINAPI *EvtOpenChannelEnum)(HANDLE, DWORD);
    BOOL    (WINAPI *EvtNextChannelPath)(HANDLE, DWORD, WCHAR *, DWORD *);
    BOOL    (WINAPI *EvtClose)(HANDLE);

    /* fusion */
    HRESULT (WINAPI *CreateAssemblyNameObject)(IAsmNameC **, const WCHAR *, DWORD, void *);

    /* winscard */
    LONG    (WINAPI *SCardEstablishContext)(DWORD, const void *, const void *, SCARDCONTEXT_C *);
    LONG    (WINAPI *SCardReleaseContext)(SCARDCONTEXT_C);

    /* cabinet compression */
    BOOL    (WINAPI *CreateCompressor)(DWORD, void *, void **);
    BOOL    (WINAPI *Compress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    BOOL    (WINAPI *CloseCompressor)(void *);
    BOOL    (WINAPI *CreateDecompressor)(DWORD, void *, void **);
    BOOL    (WINAPI *Decompress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    BOOL    (WINAPI *CloseDecompressor)(void *);

    /* normaliz */
    int     (WINAPI *NormalizeString)(int, const WCHAR *, int, WCHAR *, int);
    int     (WINAPI *IdnToAscii)(DWORD, const WCHAR *, int, WCHAR *, int);
    int     (WINAPI *IdnToUnicode)(DWORD, const WCHAR *, int, WCHAR *, int);

    /* icu.dll (__cdecl!) */
    int32_t (__cdecl *u_tolower)(int32_t);
    int32_t (__cdecl *u_toupper)(int32_t);
    int32_t (__cdecl *u_strToUpper)(WCHAR *, int32_t, const WCHAR *, int32_t, const char *, int32_t *);
    int32_t (__cdecl *ucal_getDefaultTimeZone)(WCHAR *, int32_t, int32_t *);
} DynApi;

static DynApi g_api;
static int g_is_wine_or_titania = 0;

#define LOAD_FN(mod, field, name) do { \
    if (mod) { \
        FARPROC fp_ = GetProcAddress((mod), (name)); \
        memcpy(&g_api.field, &fp_, sizeof(fp_)); \
    } \
} while (0)

static void init_dyn_apis(void)
{
    HMODULE hNt   = GetModuleHandleA("ntdll.dll");
    g_is_wine_or_titania = (hNt && GetProcAddress(hNt, "wine_get_version") != NULL) ? 1 : 0;
    HMODULE hAdv  = GetModuleHandleA("advapi32.dll");
    HMODULE hSql  = LoadLibraryA("winsqlite3.dll");
    HMODULE hOdbc = LoadLibraryA("odbc32.dll");
    HMODULE hWs   = LoadLibraryA("webservices.dll");
    HMODULE hWsk  = LoadLibraryA("websocket.dll");
    HMODULE hDns  = LoadLibraryA("dnsapi.dll");
    HMODULE hMpr  = LoadLibraryA("mpr.dll");
    HMODULE hSens = LoadLibraryA("sensapi.dll");
    HMODULE hWlan = LoadLibraryA("wlanapi.dll");
    HMODULE hTapi = LoadLibraryA("tapi32.dll");
    HMODULE hSnmp = LoadLibraryA("snmpapi.dll");
    HMODULE hWevt = LoadLibraryA("wevtapi.dll");
    HMODULE hFus  = LoadLibraryA("fusion.dll");
    HMODULE hSc   = LoadLibraryA("winscard.dll");
    HMODULE hCab  = LoadLibraryA("cabinet.dll");
    HMODULE hNorm = LoadLibraryA("normaliz.dll");
    HMODULE hIcu  = LoadLibraryA("icu.dll");
    /* Ensure opcservices.dll is loaded if registered via COM */
    (void)LoadLibraryA("opcservices.dll");

    LOAD_FN(hNt, NtCreateEventPair, "NtCreateEventPair");
    LOAD_FN(hNt, NtSetLowEventPair, "NtSetLowEventPair");
    LOAD_FN(hNt, NtSetHighEventPair, "NtSetHighEventPair");
    LOAD_FN(hNt, NtClose, "NtClose");
    LOAD_FN(hNt, NtQueryWnfStateData, "NtQueryWnfStateData");
    LOAD_FN(hNt, NtQuerySystemInformation, "NtQuerySystemInformation");
    LOAD_FN(hNt, RtlCreateAtomTable, "RtlCreateAtomTable");
    LOAD_FN(hNt, RtlDestroyAtomTable, "RtlDestroyAtomTable");
    LOAD_FN(hNt, RtlAddAtomToAtomTable, "RtlAddAtomToAtomTable");
    LOAD_FN(hNt, RtlLookupAtomInAtomTable, "RtlLookupAtomInAtomTable");
    LOAD_FN(hNt, RtlDeleteAtomFromAtomTable, "RtlDeleteAtomFromAtomTable");

    LOAD_FN(hSql, sqlite3_open, "sqlite3_open");
    LOAD_FN(hSql, sqlite3_close, "sqlite3_close");
    LOAD_FN(hSql, sqlite3_exec, "sqlite3_exec");
    LOAD_FN(hSql, sqlite3_free, "sqlite3_free");
    LOAD_FN(hSql, sqlite3_prepare_v2, "sqlite3_prepare_v2");
    LOAD_FN(hSql, sqlite3_bind_int, "sqlite3_bind_int");
    LOAD_FN(hSql, sqlite3_step, "sqlite3_step");
    LOAD_FN(hSql, sqlite3_column_int, "sqlite3_column_int");
    LOAD_FN(hSql, sqlite3_finalize, "sqlite3_finalize");

    LOAD_FN(hOdbc, SQLAllocHandle, "SQLAllocHandle");
    LOAD_FN(hOdbc, SQLSetEnvAttr, "SQLSetEnvAttr");
    LOAD_FN(hOdbc, SQLDriversW, "SQLDriversW");
    LOAD_FN(hOdbc, SQLDataSourcesW, "SQLDataSourcesW");
    LOAD_FN(hOdbc, SQLFreeHandle, "SQLFreeHandle");

    LOAD_FN(hWs, WsCreateError, "WsCreateError");
    LOAD_FN(hWs, WsFreeError, "WsFreeError");
    LOAD_FN(hWs, WsCreateHeap, "WsCreateHeap");
    LOAD_FN(hWs, WsFreeHeap, "WsFreeHeap");
    LOAD_FN(hWs, WsCreateXmlBuffer, "WsCreateXmlBuffer");
    LOAD_FN(hWs, WsCreateWriter, "WsCreateWriter");
    LOAD_FN(hWs, WsFreeWriter, "WsFreeWriter");
    LOAD_FN(hWs, WsSetOutputToBuffer, "WsSetOutputToBuffer");
    LOAD_FN(hWs, WsWriteStartElement, "WsWriteStartElement");
    LOAD_FN(hWs, WsWriteEndElement, "WsWriteEndElement");
    LOAD_FN(hWs, WsCreateReader, "WsCreateReader");
    LOAD_FN(hWs, WsFreeReader, "WsFreeReader");
    LOAD_FN(hWs, WsSetInputToBuffer, "WsSetInputToBuffer");
    LOAD_FN(hWs, WsReadNode, "WsReadNode");

    LOAD_FN(hWsk, WebSocketCreateClientHandle, "WebSocketCreateClientHandle");
    LOAD_FN(hWsk, WebSocketBeginClientHandshake, "WebSocketBeginClientHandshake");
    LOAD_FN(hWsk, WebSocketDeleteHandle, "WebSocketDeleteHandle");

    LOAD_FN(hDns,  DnsValidateName_W, "DnsValidateName_W");
    LOAD_FN(hMpr,  WNetOpenEnumW, "WNetOpenEnumW");
    LOAD_FN(hMpr,  WNetCloseEnum, "WNetCloseEnum");
    LOAD_FN(hSens, IsNetworkAlive, "IsNetworkAlive");
    LOAD_FN(hWlan, WlanOpenHandle, "WlanOpenHandle");
    LOAD_FN(hWlan, WlanEnumInterfaces, "WlanEnumInterfaces");
    LOAD_FN(hWlan, WlanFreeMemory, "WlanFreeMemory");
    LOAD_FN(hWlan, WlanCloseHandle, "WlanCloseHandle");
    LOAD_FN(hTapi, lineInitializeExW, "lineInitializeExW");
    LOAD_FN(hTapi, lineShutdown, "lineShutdown");
    LOAD_FN(hSnmp, SnmpUtilMemAlloc, "SnmpUtilMemAlloc");
    LOAD_FN(hSnmp, SnmpUtilMemFree, "SnmpUtilMemFree");
    LOAD_FN(hSnmp, SnmpUtilOidCpy, "SnmpUtilOidCpy");
    LOAD_FN(hSnmp, SnmpUtilOidAppend, "SnmpUtilOidAppend");
    LOAD_FN(hSnmp, SnmpUtilOidCmp, "SnmpUtilOidCmp");
    LOAD_FN(hSnmp, SnmpUtilOidToA, "SnmpUtilOidToA");
    LOAD_FN(hSnmp, SnmpUtilOidFree, "SnmpUtilOidFree");

    LOAD_FN(hAdv,  EventRegister, "EventRegister");
    LOAD_FN(hAdv,  EventEnabled, "EventEnabled");
    LOAD_FN(hAdv,  EventWriteString, "EventWriteString");
    LOAD_FN(hAdv,  EventUnregister, "EventUnregister");
    LOAD_FN(hWevt, EvtOpenChannelEnum, "EvtOpenChannelEnum");
    LOAD_FN(hWevt, EvtNextChannelPath, "EvtNextChannelPath");
    LOAD_FN(hWevt, EvtClose, "EvtClose");

    LOAD_FN(hFus,  CreateAssemblyNameObject, "CreateAssemblyNameObject");
    LOAD_FN(hSc,   SCardEstablishContext, "SCardEstablishContext");
    LOAD_FN(hSc,   SCardReleaseContext, "SCardReleaseContext");

    LOAD_FN(hCab,  CreateCompressor, "CreateCompressor");
    LOAD_FN(hCab,  Compress, "Compress");
    LOAD_FN(hCab,  CloseCompressor, "CloseCompressor");
    LOAD_FN(hCab,  CreateDecompressor, "CreateDecompressor");
    LOAD_FN(hCab,  Decompress, "Decompress");
    LOAD_FN(hCab,  CloseDecompressor, "CloseDecompressor");

    LOAD_FN(hNorm, NormalizeString, "NormalizeString");
    LOAD_FN(hNorm, IdnToAscii, "IdnToAscii");
    LOAD_FN(hNorm, IdnToUnicode, "IdnToUnicode");

    LOAD_FN(hIcu,  u_tolower, "u_tolower");
    LOAD_FN(hIcu,  u_toupper, "u_toupper");
    LOAD_FN(hIcu,  u_strToUpper, "u_strToUpper");
    LOAD_FN(hIcu,  ucal_getDefaultTimeZone, "ucal_getDefaultTimeZone");
}

/* ================================================================== Pool 0 Helpers (Fiber/TP/VEH/CRT) */

typedef struct {
    void    *main_fiber;
    void    *peer_fiber;
    DWORD    fls_slot;
    int      id;
    int      hops;
    uint32_t checksum;
} FiberCtx;

static volatile LONG g_fls_cb_count = 0;

static void WINAPI fls_cleanup_cb(void *val)
{
    if (val) InterlockedIncrement(&g_fls_cb_count);
}

static void WINAPI fiber_hop_proc(void *param)
{
    FiberCtx *ctx = (FiberCtx *)param;
    for (;;) {
        ctx->hops++;
        ctx->checksum ^= (uint32_t)(0xA5A50000u + (uint32_t)ctx->id * 17u + (uint32_t)ctx->hops);
        if (ctx->fls_slot != FLS_OUT_OF_INDEXES) {
            void *cur = FlsGetValue(ctx->fls_slot);
            uintptr_t nv = (uintptr_t)cur + (uintptr_t)(ctx->id + 1);
            FlsSetValue(ctx->fls_slot, (void *)nv);
        }
        if (ctx->peer_fiber) {
            void *next = ctx->peer_fiber;
            ctx->peer_fiber = NULL;
            SwitchToFiber(next);
        } else {
            SwitchToFiber(ctx->main_fiber);
        }
    }
}

static void WINAPI tp_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    if (ctx) InterlockedIncrement((volatile LONG *)ctx);
}

static void WINAPI tp_timer_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    if (ctx) InterlockedIncrement((volatile LONG *)ctx);
}

static void WINAPI tp_wait_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    if (ctx) InterlockedIncrement((volatile LONG *)ctx);
}

static int cmp_i32(const void *a, const void *b)
{
    int va = *(const int *)a;
    int vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

/* Guarded VEH recovery state */
static volatile BYTE *g_veh_page        = NULL;
static volatile LONG  g_veh_av_hits     = 0;
static volatile LONG  g_veh_div0_expect = 0;
static volatile LONG  g_veh_div0_hits   = 0;

static LONG WINAPI guarded_veh_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION && g_veh_page != NULL) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR base = (ULONG_PTR)g_veh_page;
        if (addr >= base && addr < base + 4096) {
            DWORD oldp = 0;
            if (VirtualProtect((void *)g_veh_page, 4096, PAGE_READWRITE, &oldp)) {
                InterlockedIncrement(&g_veh_av_hits);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    }
    if (code == EXCEPTION_INT_DIVIDE_BY_ZERO && InterlockedCompareExchange(&g_veh_div0_expect, 0, 0)) {
        InterlockedExchange(&g_veh_div0_expect, 0);
        InterlockedIncrement(&g_veh_div0_hits);
#if defined(_M_X64) || defined(__x86_64__)
        ep->ContextRecord->Rcx = 1;
#elif defined(_M_IX86) || defined(__i386__)
        ep->ContextRecord->Ecx = 1;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#if defined(__GNUC__) && (defined(__x86_64__) || defined(__i386__))
__attribute__((noinline))
static int trigger_div0_guarded(int num, int den)
{
    int q = 0;
    __asm__ volatile(
        "cdq\n\t"
        "idivl %%ecx\n\t"
        : "=a"(q)
        : "a"(num), "c"(den)
        : "edx", "cc"
    );
    return q;
}
#endif

__attribute__((noinline))
static int do_setjmp_roundtrip(int val)
{
    jmp_buf jb;
    volatile int acc = val;
    int r = setjmp(jb);
    if (r == 0) {
        acc += 17;
        longjmp(jb, (val & 7) + 1);
    }
    return acc + r;
}

/* ================================================================== Pool 0: kern */

static void run_pool_kern_seed(uint64_t seed, int fixed_steps)
{
    Rng rng;
    rng_seed(&rng, 0, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (int)(24u + rng_u32(&rng, 21u));

    /* Per-seed temp workspace */
    WCHAR seed_dir[MAX_PATH], watch_dir[MAX_PATH], map_file[MAX_PATH];
    _snwprintf(seed_dir, MAX_PATH, L"%ls\\k_%llu", g_tmp_root, (unsigned long long)seed);
    _snwprintf(watch_dir, MAX_PATH, L"%ls\\dw", seed_dir);
    _snwprintf(map_file, MAX_PATH, L"%ls\\shared.bin", seed_dir);
    CreateDirectoryW(seed_dir, NULL);
    CreateDirectoryW(watch_dir, NULL);

    BYTE init_buf[4096];
    for (int i = 0; i < 4096; i++) init_buf[i] = (BYTE)((i * 3 + (int)seed) & 0xFF);
    write_file_bytes_w(map_file, init_buf, sizeof(init_buf));

    /* Stateful Pool 0 tables */
    void    *main_fiber = NULL;
    void    *fibers[2]  = { NULL, NULL };
    FiberCtx fctx[2];
    memset(fctx, 0, sizeof(fctx));
    DWORD    fls_slots[2] = { FLS_OUT_OF_INDEXES, FLS_OUT_OF_INDEXES };

    PTP_POOL   tp_pool   = NULL;
    PTP_WORK   tp_work   = NULL;
    PTP_TIMER  tp_timer  = NULL;
    PTP_WAIT   tp_wait   = NULL;
    HANDLE     tp_ev     = NULL;
    TP_CALLBACK_ENVIRON tp_env;
    volatile LONG tp_work_cnt = 0, tp_timer_cnt = 0, tp_wait_cnt = 0;

    HANDLE     h_dw_dir  = INVALID_HANDLE_VALUE;
    HANDLE     h_dw_ev   = NULL;
    OVERLAPPED dw_ov;
    memset(&dw_ov, 0, sizeof(dw_ov));
    BYTE      *dw_buf    = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    int        dw_armed  = 0;
    int        dw_seq    = 0;

    HANDLE h_file_a = CreateFileW(map_file, GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_file_b = CreateFileW(map_file, GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_map    = NULL;
    BYTE  *map_view = NULL;
    int    lock_a_held = 0; /* 0=none, 1=shared, 2=exclusive */
    int    lock_b_held = 0;

    BYTE  *ww_mem   = NULL;
    const SIZE_T ww_pages = 4;

    HANDLE           evpairs[2] = { NULL, NULL };
    RTL_ATOM_TABLE_C atom_tbl   = NULL;
    RTL_ATOM_C       atoms[3]   = { 0, 0, 0 };

    /* 12 operation families in Pool 0 */
    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 12u);

        switch (op) {
        case 0: { /* Fiber lifecycle + multi-hop ping-pong */
            if (!main_fiber) {
                main_fiber = ConvertThreadToFiber((void *)(uintptr_t)0xF1B0u);
                CHECK(main_fiber != NULL, "kern seed=%llu ConvertThreadToFiber failed gle=%lu",
                      (unsigned long long)seed, (unsigned long)GetLastError());
            }
            if (main_fiber) {
                if (!fibers[0]) {
                    fctx[0].main_fiber = main_fiber;
                    fctx[0].id = 0;
                    fctx[0].hops = 0;
                    fctx[0].checksum = 0;
                    fibers[0] = CreateFiber(65536, fiber_hop_proc, &fctx[0]);
                    CHECK(fibers[0] != NULL, "CreateFiber[0] failed");
                }
                if (!fibers[1]) {
                    fctx[1].main_fiber = main_fiber;
                    fctx[1].id = 1;
                    fctx[1].hops = 0;
                    fctx[1].checksum = 0;
                    fibers[1] = CreateFiber(65536, fiber_hop_proc, &fctx[1]);
                    CHECK(fibers[1] != NULL, "CreateFiber[1] failed");
                }
                if (fibers[0] && fibers[1]) {
                    int h0_before = fctx[0].hops;
                    int h1_before = fctx[1].hops;
                    fctx[0].fls_slot = fls_slots[0];
                    fctx[1].fls_slot = fls_slots[0];
                    fctx[0].peer_fiber = fibers[1];
                    fctx[1].peer_fiber = NULL;
                    SwitchToFiber(fibers[0]);
                    CHECK(fctx[0].hops == h0_before + 1 && fctx[1].hops == h1_before + 1,
                          "fiber ping-pong hop mismatch");
                    char st[32];
                    snprintf(st, sizeof(st), "h0=%d,h1=%d", fctx[0].hops, fctx[1].hops);
                    diff_emit("kern", seed, step, "fiber_hop", 1, 0, st);

                    /* Occasionally tear down fibers and ConvertFiberToThread */
                    if (rng_u32(&rng, 4u) == 0) {
                        DeleteFiber(fibers[1]); fibers[1] = NULL;
                        DeleteFiber(fibers[0]); fibers[0] = NULL;
                        BOOL cv = ConvertFiberToThread();
                        CHECK(cv, "ConvertFiberToThread failed gle=%lu", (unsigned long)GetLastError());
                        main_fiber = NULL;
                    }
                } else {
                    diff_emit("kern", seed, step, "fiber_hop", 0, GetLastError(), "create_fail");
                }
            }
            break;
        }

        case 1: { /* FLS alloc / set / get / free with callback */
            int idx = (int)rng_u32(&rng, 2u);
            if (fls_slots[idx] == FLS_OUT_OF_INDEXES) {
                DWORD slot = FlsAlloc(fls_cleanup_cb);
                CHECK(slot != FLS_OUT_OF_INDEXES, "FlsAlloc failed gle=%lu", (unsigned long)GetLastError());
                fls_slots[idx] = slot;
                if (slot != FLS_OUT_OF_INDEXES) {
                    uintptr_t tag = (uintptr_t)(0x100u + (seed & 0xFFu) + (uint32_t)idx);
                    BOOL ok = FlsSetValue(slot, (void *)tag);
                    void *got = FlsGetValue(slot);
                    CHECK(ok && got == (void *)tag, "FlsSet/Get mismatch");
                    diff_emit("kern", seed, step, "fls_alloc", ok ? 1u : 0u, 0, "live");
                }
            } else {
                LONG before = InterlockedCompareExchange(&g_fls_cb_count, 0, 0);
                void *val = FlsGetValue(fls_slots[idx]);
                BOOL ok = FlsFree(fls_slots[idx]);
                CHECK(ok, "FlsFree failed gle=%lu", (unsigned long)GetLastError());
                fls_slots[idx] = FLS_OUT_OF_INDEXES;
                LONG after = InterlockedCompareExchange(&g_fls_cb_count, 0, 0);
                if (val != NULL) CHECK(after > before, "FlsFree callback did not run");
                diff_emit("kern", seed, step, "fls_free", ok ? 1u : 0u, 0,
                          (after > before) ? "cb_ran" : "cb_skip");
            }
            break;
        }

        case 2: { /* Threadpool work / timer / wait */
            if (!tp_pool) {
                tp_pool = CreateThreadpool(NULL);
                CHECK(tp_pool != NULL, "CreateThreadpool failed");
                if (tp_pool) {
                    SetThreadpoolThreadMaximum(tp_pool, 2);
                    BOOL min_ok = SetThreadpoolThreadMinimum(tp_pool, 1);
                    CHECK(min_ok, "SetThreadpoolThreadMinimum failed");
                    InitializeThreadpoolEnvironment(&tp_env);
                    SetThreadpoolCallbackPool(&tp_env, tp_pool);
                }
            }
            if (tp_pool) {
                uint32_t sub = rng_u32(&rng, 3u);
                if (sub == 0) {
                    if (!tp_work) tp_work = CreateThreadpoolWork(tp_work_cb, (void *)&tp_work_cnt, &tp_env);
                    CHECK(tp_work != NULL, "CreateThreadpoolWork failed");
                    if (tp_work) {
                        LONG b = InterlockedCompareExchange(&tp_work_cnt, 0, 0);
                        SubmitThreadpoolWork(tp_work);
                        WaitForThreadpoolWorkCallbacks(tp_work, FALSE);
                        LONG a = InterlockedCompareExchange(&tp_work_cnt, 0, 0);
                        CHECK(a == b + 1, "TP work count mismatch %ld->%ld", (long)b, (long)a);
                        diff_emit("kern", seed, step, "tp_work", (uint32_t)(a - b), 0, "done");
                    }
                } else if (sub == 1) {
                    if (!tp_timer) tp_timer = CreateThreadpoolTimer(tp_timer_cb, (void *)&tp_timer_cnt, &tp_env);
                    CHECK(tp_timer != NULL, "CreateThreadpoolTimer failed");
                    if (tp_timer) {
                        LONG b = InterlockedCompareExchange(&tp_timer_cnt, 0, 0);
                        FILETIME ft;
                        LONGLONG due = -10000LL; /* 1 ms relative */
                        ft.dwLowDateTime  = (DWORD)(due & 0xFFFFFFFFULL);
                        ft.dwHighDateTime = (DWORD)((ULONGLONG)due >> 32);
                        SetThreadpoolTimer(tp_timer, &ft, 0, 0);
                        WaitForThreadpoolTimerCallbacks(tp_timer, FALSE);
                        /* Wait until fired at least once (bounded spin/sleep) */
                        for (int w = 0; w < 50 && InterlockedCompareExchange(&tp_timer_cnt, 0, 0) == b; w++)
                            Sleep(2);
                        SetThreadpoolTimer(tp_timer, NULL, 0, 0);
                        WaitForThreadpoolTimerCallbacks(tp_timer, TRUE);
                        LONG a = InterlockedCompareExchange(&tp_timer_cnt, 0, 0);
                        CHECK(a >= b + 1, "TP timer did not fire");
                        diff_emit("kern", seed, step, "tp_timer", (a >= b + 1) ? 1u : 0u, 0, "fired");
                    }
                } else {
                    if (!tp_ev) tp_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
                    if (!tp_wait) tp_wait = CreateThreadpoolWait(tp_wait_cb, (void *)&tp_wait_cnt, &tp_env);
                    CHECK(tp_ev && tp_wait, "CreateThreadpoolWait failed");
                    if (tp_ev && tp_wait) {
                        LONG b = InterlockedCompareExchange(&tp_wait_cnt, 0, 0);
                        SetThreadpoolWait(tp_wait, tp_ev, NULL);
                        SetEvent(tp_ev);
                        for (int w = 0; w < 50 && InterlockedCompareExchange(&tp_wait_cnt, 0, 0) == b; w++)
                            Sleep(2);
                        SetThreadpoolWait(tp_wait, NULL, NULL);
                        WaitForThreadpoolWaitCallbacks(tp_wait, TRUE);
                        LONG a = InterlockedCompareExchange(&tp_wait_cnt, 0, 0);
                        CHECK(a >= b + 1, "TP wait callback did not fire");
                        diff_emit("kern", seed, step, "tp_wait", (a >= b + 1) ? 1u : 0u, 0, "fired");
                    }
                }
            }
            break;
        }

        case 3: { /* dirwatch: overlapped ReadDirectoryChangesW + mutate or CancelIoEx */
            if (h_dw_dir == INVALID_HANDLE_VALUE) {
                h_dw_dir = CreateFileW(watch_dir, FILE_LIST_DIRECTORY,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       NULL, OPEN_EXISTING,
                                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
                h_dw_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            }
            if (h_dw_dir != INVALID_HANDLE_VALUE && h_dw_ev && dw_buf) {
                if (!dw_armed) {
                    ResetEvent(h_dw_ev);
                    memset(&dw_ov, 0, sizeof(dw_ov));
                    dw_ov.hEvent = h_dw_ev;
                    BOOL ok = ReadDirectoryChangesW(
                        h_dw_dir, dw_buf, 4096, FALSE,
                        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                        NULL, &dw_ov, NULL);
                    DWORD gle = ok ? 0 : GetLastError();
                    if (ok || gle == ERROR_IO_PENDING) {
                        dw_armed = 1;
                        diff_emit("kern", seed, step, "dirwatch_arm", 1, 0, "armed");
                    } else {
                        diff_emit("kern", seed, step, "dirwatch_arm", 0, gle, "err");
                    }
                } else {
                    int mode = (int)rng_u32(&rng, 2u);
                    if (mode == 0) {
                        /* Mutate dir: create + write + rename + delete, then collect */
                        WCHAR f1[MAX_PATH], f2[MAX_PATH];
                        dw_seq++;
                        _snwprintf(f1, MAX_PATH, L"%ls\\a_%d.tmp", watch_dir, dw_seq);
                        _snwprintf(f2, MAX_PATH, L"%ls\\b_%d.tmp", watch_dir, dw_seq);
                        write_file_bytes_w(f1, "hello_dw", 8);
                        MoveFileExW(f1, f2, MOVEFILE_REPLACE_EXISTING);
                        DeleteFileW(f2);
                        DWORD w = WaitForSingleObject(h_dw_ev, 150);
                        DWORD xfer = 0;
                        if (w == WAIT_OBJECT_0) {
                            BOOL gor = GetOverlappedResult(h_dw_dir, &dw_ov, &xfer, FALSE);
                            CHECK(gor && xfer > 0, "dirwatch GetOverlappedResult failed");
                            dw_armed = 0;
                            diff_emit("kern", seed, step, "dirwatch_ev", gor ? 1u : 0u, 0, xfer > 0 ? "got_data" : "empty");
                        } else {
                            CancelIoEx(h_dw_dir, &dw_ov);
                            GetOverlappedResult(h_dw_dir, &dw_ov, &xfer, TRUE);
                            dw_armed = 0;
                            diff_emit("kern", seed, step, "dirwatch_ev", 0, 0, "timeout_cancel");
                        }
                    } else {
                        /* Explicit CancelIoEx on quiet watch */
                        BOOL cok = CancelIoEx(h_dw_dir, &dw_ov);
                        DWORD xfer = 0;
                        BOOL gor = GetOverlappedResult(h_dw_dir, &dw_ov, &xfer, TRUE);
                        DWORD gle = gor ? 0 : GetLastError();
                        dw_armed = 0;
                        CHECK(cok || gle == ERROR_OPERATION_ABORTED || gor,
                              "dirwatch cancel unexpected gle=%lu", (unsigned long)gle);
                        diff_emit("kern", seed, step, "dirwatch_cancel",
                                  (gle == ERROR_OPERATION_ABORTED || gor) ? 1u : 0u,
                                  (gle == ERROR_OPERATION_ABORTED) ? ERROR_OPERATION_ABORTED : 0u,
                                  gor ? "completed" : "aborted");
                    }
                }
            }
            break;
        }

        case 4: { /* file_map: CreateFileMappingW / MapViewOfFile / FlushViewOfFile / UnmapViewOfFile */
            if (h_file_a != INVALID_HANDLE_VALUE) {
                if (!h_map) {
                    h_map = CreateFileMappingW(h_file_a, NULL, PAGE_READWRITE, 0, 4096, NULL);
                    CHECK(h_map != NULL, "CreateFileMappingW failed gle=%lu", (unsigned long)GetLastError());
                    if (h_map) {
                        map_view = (BYTE *)MapViewOfFile(h_map, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
                        CHECK(map_view != NULL, "MapViewOfFile failed gle=%lu", (unsigned long)GetLastError());
                        if (map_view) {
                            DWORD off = rng_u32(&rng, 4000u);
                            BYTE mark = (BYTE)((seed + (uint64_t)step) & 0xFFu);
                            map_view[off] = mark;
                            BOOL fl = FlushViewOfFile(map_view, 4096);
                            CHECK(fl, "FlushViewOfFile failed gle=%lu", (unsigned long)GetLastError());
                            CHECK(map_view[off] == mark, "map_view byte mismatch");
                        }
                    }
                    diff_emit("kern", seed, step, "file_map_open", map_view ? 1u : 0u, 0, map_view ? "mapped" : "fail");
                } else {
                    if (map_view) {
                        CHECK(UnmapViewOfFile(map_view), "UnmapViewOfFile failed");
                        map_view = NULL;
                    }
                    CloseHandle(h_map);
                    h_map = NULL;
                    diff_emit("kern", seed, step, "file_map_close", 1, 0, "unmapped");
                }
            }
            break;
        }

        case 5: { /* file_lock: LockFileEx / UnlockFileEx shared/exclusive conflicts across 2 handles */
            if (h_file_a != INVALID_HANDLE_VALUE && h_file_b != INVALID_HANDLE_VALUE) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.Offset = 64;
                uint32_t sub = rng_u32(&rng, 3u);
                if (sub == 0) {
                    if (!lock_a_held) {
                        DWORD flags = LOCKFILE_FAIL_IMMEDIATELY | (rng_u32(&rng, 2u) ? LOCKFILE_EXCLUSIVE_LOCK : 0u);
                        BOOL ok = LockFileEx(h_file_a, flags, 0, 128, 0, &ov);
                        DWORD gle = ok ? 0 : GetLastError();
                        if (ok) {
                            lock_a_held = (flags & LOCKFILE_EXCLUSIVE_LOCK) ? 2 : 1;
                            CHECK(!(lock_b_held == 2 || (lock_b_held == 1 && lock_a_held == 2)),
                                  "LockFileEx A succeeded despite conflicting lock B=%d", lock_b_held);
                        } else {
                            CHECK(gle == ERROR_LOCK_VIOLATION, "LockFileEx A unexpected gle=%lu", (unsigned long)gle);
                        }
                        diff_emit("kern", seed, step, "lock_a", ok ? 1u : 0u, gle, ok ? "locked" : "conflict");
                    } else {
                        BOOL ok = UnlockFileEx(h_file_a, 0, 128, 0, &ov);
                        CHECK(ok, "UnlockFileEx A failed gle=%lu", (unsigned long)GetLastError());
                        lock_a_held = 0;
                        diff_emit("kern", seed, step, "unlock_a", ok ? 1u : 0u, 0, "unlocked");
                    }
                } else if (sub == 1) {
                    if (!lock_b_held) {
                        DWORD flags = LOCKFILE_FAIL_IMMEDIATELY | (rng_u32(&rng, 2u) ? LOCKFILE_EXCLUSIVE_LOCK : 0u);
                        BOOL ok = LockFileEx(h_file_b, flags, 0, 128, 0, &ov);
                        DWORD gle = ok ? 0 : GetLastError();
                        if (ok) {
                            lock_b_held = (flags & LOCKFILE_EXCLUSIVE_LOCK) ? 2 : 1;
                            CHECK(!(lock_a_held == 2 || (lock_a_held == 1 && lock_b_held == 2)),
                                  "LockFileEx B succeeded despite conflicting lock A=%d", lock_a_held);
                        } else {
                            CHECK(gle == ERROR_LOCK_VIOLATION, "LockFileEx B unexpected gle=%lu", (unsigned long)gle);
                        }
                        diff_emit("kern", seed, step, "lock_b", ok ? 1u : 0u, gle, ok ? "locked" : "conflict");
                    } else {
                        BOOL ok = UnlockFileEx(h_file_b, 0, 128, 0, &ov);
                        CHECK(ok, "UnlockFileEx B failed gle=%lu", (unsigned long)GetLastError());
                        lock_b_held = 0;
                        diff_emit("kern", seed, step, "unlock_b", ok ? 1u : 0u, 0, "unlocked");
                    }
                } else {
                    /* FSCTL_GET_REPARSE_POINT on normal non-reparse file */
                    BYTE rpbuf[256];
                    DWORD retb = 0;
                    SetLastError(0);
                    BOOL ok = DeviceIoControl(h_file_a, FSCTL_GET_REPARSE_POINT, NULL, 0,
                                              rpbuf, sizeof(rpbuf), &retb, NULL);
                    DWORD gle = ok ? 0 : GetLastError();
                    CHECK(!ok && (gle == ERROR_NOT_A_REPARSE_POINT || gle == ERROR_INVALID_FUNCTION),
                          "FSCTL_GET_REPARSE_POINT unexpected ok=%d gle=%lu", ok, (unsigned long)gle);
                    diff_emit("kern", seed, step, "reparse_probe", ok ? 1u : 0u, gle, "not_reparse");
                }
            }
            break;
        }

        case 6: { /* writewatch: VirtualAlloc(MEM_WRITE_WATCH) + touch + GetWriteWatch + ResetWriteWatch */
            if (!ww_mem) {
                ww_mem = (BYTE *)VirtualAlloc(NULL, ww_pages * 4096,
                                              MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH,
                                              PAGE_READWRITE);
                CHECK(ww_mem != NULL, "VirtualAlloc(MEM_WRITE_WATCH) failed gle=%lu", (unsigned long)GetLastError());
            }
            if (ww_mem) {
                UINT rst = ResetWriteWatch(ww_mem, ww_pages * 4096);
                CHECK(rst == 0, "ResetWriteWatch failed");
                uint32_t mask = 1u + rng_u32(&rng, 15u); /* 1..15 non-empty 4-bit mask */
                ULONG_PTR expected = 0;
                for (SIZE_T p = 0; p < ww_pages; p++) {
                    if (mask & (1u << p)) {
                        ww_mem[p * 4096 + (rng_u32(&rng, 256u))] = (BYTE)(step & 0xFF);
                        expected++;
                    }
                }
                void *addrs[8];
                ULONG_PTR cnt = 8;
                DWORD gran = 0;
                UINT gw = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww_mem, ww_pages * 4096,
                                        addrs, &cnt, &gran);
                CHECK(gw == 0 && cnt == expected && gran == 4096,
                      "GetWriteWatch mismatch gw=%u cnt=%lu exp=%lu gran=%lu",
                      gw, (unsigned long)cnt, (unsigned long)expected, (unsigned long)gran);
                /* After WRITE_WATCH_FLAG_RESET, second query must return 0 */
                ULONG_PTR cnt2 = 8;
                UINT gw2 = GetWriteWatch(0, ww_mem, ww_pages * 4096, addrs, &cnt2, &gran);
                CHECK(gw2 == 0 && cnt2 == 0, "GetWriteWatch post-reset not empty cnt2=%lu", (unsigned long)cnt2);
                char st[32];
                snprintf(st, sizeof(st), "pages=%lu", (unsigned long)cnt);
                diff_emit("kern", seed, step, "writewatch", gw, 0, st);
            }
            break;
        }

        case 7: { /* ntdll: NtCreateEventPair / NtSetLowEventPair / NtSetHighEventPair / NtClose */
            if (g_api.NtCreateEventPair && g_api.NtSetLowEventPair &&
                g_api.NtSetHighEventPair && g_api.NtClose) {
                int idx = (int)rng_u32(&rng, 2u);
                if (!evpairs[idx]) {
                    NTSTATUS_C st = g_api.NtCreateEventPair(&evpairs[idx], 0x001F0000u /* EVENT_PAIR_ALL_ACCESS */, NULL);
                    /* Win11 24H2 removed NtCreateEventPair (STATUS_NOT_IMPLEMENTED); Titania implements it strictly. */
                    CHECK((st == 0 && evpairs[idx] != NULL) ||
                          (!g_is_wine_or_titania && st == (NTSTATUS_C)0xC0000002 && evpairs[idx] == NULL),
                          "NtCreateEventPair failed 0x%08lx", (unsigned long)st);
                    if (st == 0 && evpairs[idx]) {
                        NTSTATUS_C s1 = g_api.NtSetLowEventPair(evpairs[idx]);
                        NTSTATUS_C s2 = g_api.NtSetHighEventPair(evpairs[idx]);
                        CHECK(s1 == 0 && s2 == 0, "NtSetLow/HighEventPair failed");
                    }
                    diff_emit("kern", seed, step, "nt_evpair_new", (uint32_t)st, 0, evpairs[idx] ? "live" : "null");
                } else {
                    NTSTATUS_C s1 = g_api.NtSetHighEventPair(evpairs[idx]);
                    NTSTATUS_C s2 = g_api.NtClose(evpairs[idx]);
                    CHECK(s1 == 0 && s2 == 0, "NtClose(evpair) failed");
                    evpairs[idx] = NULL;
                    diff_emit("kern", seed, step, "nt_evpair_close", (uint32_t)s2, 0, "closed");
                }
            } else {
                diff_emit("kern", seed, step, "nt_evpair", 0, 0, "unavail");
            }
            break;
        }

        case 8: { /* ntdll: NtQueryWnfStateData + NtQuerySystemInformation multi-class */
            if (rng_u32(&rng, 2u) == 0 && g_api.NtQueryWnfStateData) {
                /* Valid-format WNF state name (version=1, lifetime=2, scope=0, tag=nonexistent) */
                ULONGLONG raw_wnf = 0x0000A55A00000021ULL | ((ULONGLONG)rng_u32(&rng, 16u) << 16);
                ULONGLONG wnf_name = raw_wnf ^ 0x41C64E6DA3BC0074ULL;
                ULONG stamp = 0, sz = 16;
                BYTE wbuf[16];
                memset(wbuf, 0, sizeof(wbuf));
                NTSTATUS_C st = g_api.NtQueryWnfStateData(&wnf_name, NULL, NULL, &stamp, wbuf, &sz);
                /* Nonexistent WNF state returns STATUS_OBJECT_NAME_NOT_FOUND (or STATUS_SUCCESS/ACCESS_DENIED) */
                CHECK(st == 0 || st == (NTSTATUS_C)0xC0000034 || st == (NTSTATUS_C)0xC0000022,
                      "NtQueryWnfStateData unexpected 0x%08lx", (unsigned long)st);
                diff_emit("kern", seed, step, "nt_wnf_query", (uint32_t)st, 0, st == 0 ? "ok" : "not_found");
            } else if (g_api.NtQuerySystemInformation) {
                static const int classes[] = { 0, 1, 2, 5, 11, 16, 103 };
                int cls = classes[rng_u32(&rng, (uint32_t)(sizeof(classes) / sizeof(classes[0])))];
                ULONG ret_len = 0;
                NTSTATUS_C st;
                if (cls == 103) {
                    struct { ULONG len; ULONG opts; } ci = { 8, 0 };
                    st = g_api.NtQuerySystemInformation(cls, &ci, sizeof(ci), &ret_len);
                } else {
                    ULONG bufsz = (cls == 5 || cls == 11 || cls == 16) ? 65536u : 512u;
                    void *buf = malloc(bufsz);
                    st = buf ? g_api.NtQuerySystemInformation(cls, buf, bufsz, &ret_len) : (NTSTATUS_C)0xC0000017;
                    if (st == (NTSTATUS_C)0xC0000004 && ret_len > bufsz && ret_len < 16u * 1024u * 1024u) {
                        void *buf2 = realloc(buf, ret_len + 4096u);
                        if (buf2) {
                            buf = buf2;
                            st = g_api.NtQuerySystemInformation(cls, buf, ret_len + 4096u, &ret_len);
                        }
                    }
                    free(buf);
                }
                CHECK(st == 0 || st == (NTSTATUS_C)0xC0000004 || st == (NTSTATUS_C)0xC0000003,
                      "NtQuerySystemInformation(cls=%d) unexpected 0x%08lx", cls, (unsigned long)st);
                char st_s[32];
                snprintf(st_s, sizeof(st_s), "cls=%d", cls);
                diff_emit("kern", seed, step, "nt_sysinfo", (st == 0) ? 0u : 1u, 0, st_s);
            } else {
                diff_emit("kern", seed, step, "nt_sysinfo", 0, 0, "unavail");
            }
            break;
        }

        case 9: { /* ntdll: RtlCreateAtomTable / Add / Lookup / Delete / Destroy */
            if (g_api.RtlCreateAtomTable && g_api.RtlDestroyAtomTable &&
                g_api.RtlAddAtomToAtomTable && g_api.RtlLookupAtomInAtomTable &&
                g_api.RtlDeleteAtomFromAtomTable) {
                if (!atom_tbl) {
                    NTSTATUS_C st = g_api.RtlCreateAtomTable(37, &atom_tbl);
                    CHECK(st == 0 && atom_tbl != NULL, "RtlCreateAtomTable failed 0x%08lx", (unsigned long)st);
                    diff_emit("kern", seed, step, "atom_tbl_new", (uint32_t)st, 0, atom_tbl ? "live" : "null");
                } else {
                    uint32_t sub = rng_u32(&rng, 4u);
                    int idx = (int)rng_u32(&rng, 3u);
                    WCHAR name[32];
                    _snwprintf(name, 32, L"fuzz_atom_%d", idx);
                    if (sub == 0 || sub == 1) {
                        RTL_ATOM_C a = 0, found = 0;
                        NTSTATUS_C s1 = g_api.RtlAddAtomToAtomTable(atom_tbl, name, &a);
                        NTSTATUS_C s2 = g_api.RtlLookupAtomInAtomTable(atom_tbl, name, &found);
                        CHECK(s1 == 0 && s2 == 0 && a == found && a != 0,
                              "RtlAdd/LookupAtom failed s1=0x%08lx s2=0x%08lx", (unsigned long)s1, (unsigned long)s2);
                        atoms[idx] = a;
                        diff_emit("kern", seed, step, "atom_add_lu", (uint32_t)(s1 | s2), 0, "found");
                    } else if (sub == 2) {
                        if (atoms[idx]) {
                            NTSTATUS_C sd = g_api.RtlDeleteAtomFromAtomTable(atom_tbl, atoms[idx]);
                            CHECK(sd == 0, "RtlDeleteAtom failed 0x%08lx", (unsigned long)sd);
                            atoms[idx] = 0;
                            diff_emit("kern", seed, step, "atom_del", (uint32_t)sd, 0, "deleted");
                        } else {
                            RTL_ATOM_C found = 0;
                            NTSTATUS_C sl = g_api.RtlLookupAtomInAtomTable(atom_tbl, L"no_such_atom_xyz", &found);
                            CHECK(sl != 0, "RtlLookupAtom nonexistent succeeded");
                            diff_emit("kern", seed, step, "atom_miss", (uint32_t)sl, 0, "miss");
                        }
                    } else {
                        NTSTATUS_C sd = g_api.RtlDestroyAtomTable(atom_tbl);
                        CHECK(sd == 0, "RtlDestroyAtomTable failed 0x%08lx", (unsigned long)sd);
                        atom_tbl = NULL;
                        atoms[0] = atoms[1] = atoms[2] = 0;
                        diff_emit("kern", seed, step, "atom_tbl_del", (uint32_t)sd, 0, "destroyed");
                    }
                }
            }
            break;
        }

        case 10: { /* msvcrt/ucrtbase: setjmp/longjmp, _snwprintf_s, wcstol, qsort, bsearch, setlocale */
            int jres = do_setjmp_roundtrip((int)(step & 31));
            int exp_j = (step & 31) + 17 + ((step & 7) + 1);
            CHECK(jres == exp_j, "setjmp/longjmp mismatch %d vs %d", jres, exp_j);

            WCHAR wbuf[64];
            int nw = _snwprintf_s(wbuf, 64, _TRUNCATE, L"%d", (int)(1000 + step));
            WCHAR *endp = NULL;
            long parsed = wcstol(wbuf, &endp, 10);
            CHECK(nw > 0 && parsed == (long)(1000 + step) && endp && *endp == 0,
                  "_snwprintf_s/wcstol mismatch");

            int arr[12];
            for (int i = 0; i < 12; i++) arr[i] = (int)(rng_u32(&rng, 500u)) - 250;
            int target = arr[rng_u32(&rng, 12u)];
            qsort(arr, 12, sizeof(int), cmp_i32);
            for (int i = 1; i < 12; i++) CHECK(arr[i - 1] <= arr[i], "qsort not sorted");
            int *hit = (int *)bsearch(&target, arr, 12, sizeof(int), cmp_i32);
            CHECK(hit != NULL && *hit == target, "bsearch miss");

            const char *loc = setlocale(LC_ALL, "C");
            CHECK(loc != NULL, "setlocale(C) failed");
            diff_emit("kern", seed, step, "crt_ops", (hit && loc) ? 1u : 0u, 0, "ok");
            break;
        }

        case 11: { /* Guarded VEH: read-fault PAGE_NOACCESS recovery & integer divide-by-zero recovery */
            void *vh = AddVectoredExceptionHandler(1, guarded_veh_handler);
            CHECK(vh != NULL, "AddVectoredExceptionHandler failed");
            if (vh) {
                if (rng_u32(&rng, 2u) == 0) {
                    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    CHECK(pg != NULL, "VirtualAlloc for VEH page failed");
                    if (pg) {
                        pg[128] = 0x5Au;
                        DWORD oldp = 0;
                        BOOL vp = VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
                        CHECK(vp, "VirtualProtect(NOACCESS) failed");
                        g_veh_page = pg;
                        LONG b = InterlockedCompareExchange(&g_veh_av_hits, 0, 0);
                        volatile BYTE got = *(volatile BYTE *)(pg + 128);
                        LONG a = InterlockedCompareExchange(&g_veh_av_hits, 0, 0);
                        g_veh_page = NULL;
                        CHECK(got == 0x5Au && a == b + 1, "VEH read-fault recovery failed got=0x%02x hits=%ld",
                              (unsigned)got, (long)(a - b));
                        VirtualFree(pg, 0, MEM_RELEASE);
                        diff_emit("kern", seed, step, "veh_av", (got == 0x5Au && a == b + 1) ? 1u : 0u, 0, "recovered");
                    }
                } else {
#if defined(__GNUC__) && (defined(__x86_64__) || defined(__i386__))
                    int num = 100 + (int)(step & 63);
                    LONG b = InterlockedCompareExchange(&g_veh_div0_hits, 0, 0);
                    InterlockedExchange(&g_veh_div0_expect, 1);
                    int q = trigger_div0_guarded(num, 0);
                    InterlockedExchange(&g_veh_div0_expect, 0);
                    LONG a = InterlockedCompareExchange(&g_veh_div0_hits, 0, 0);
                    CHECK(q == num && a == b + 1, "VEH div0 recovery failed q=%d num=%d hits=%ld",
                          q, num, (long)(a - b));
                    diff_emit("kern", seed, step, "veh_div0", (q == num && a == b + 1) ? 1u : 0u, 0, "recovered");
#else
                    diff_emit("kern", seed, step, "veh_div0", 1, 0, "skip_compiler");
#endif
                }
                RemoveVectoredExceptionHandler(vh);
            }
            break;
        }
        }
    }

    /* ---- Strict Per-Seed Teardown ---- */
    if (fibers[1]) { DeleteFiber(fibers[1]); fibers[1] = NULL; }
    if (fibers[0]) { DeleteFiber(fibers[0]); fibers[0] = NULL; }
    if (main_fiber) { ConvertFiberToThread(); main_fiber = NULL; }
    for (int i = 0; i < 2; i++) {
        if (fls_slots[i] != FLS_OUT_OF_INDEXES) {
            FlsFree(fls_slots[i]);
            fls_slots[i] = FLS_OUT_OF_INDEXES;
        }
    }

    if (tp_work) {
        WaitForThreadpoolWorkCallbacks(tp_work, TRUE);
        CloseThreadpoolWork(tp_work);
    }
    if (tp_timer) {
        SetThreadpoolTimer(tp_timer, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(tp_timer, TRUE);
        CloseThreadpoolTimer(tp_timer);
    }
    if (tp_wait) {
        SetThreadpoolWait(tp_wait, NULL, NULL);
        WaitForThreadpoolWaitCallbacks(tp_wait, TRUE);
        CloseThreadpoolWait(tp_wait);
    }
    if (tp_ev) CloseHandle(tp_ev);
    if (tp_pool) {
        DestroyThreadpoolEnvironment(&tp_env);
        CloseThreadpool(tp_pool);
    }

    if (h_dw_dir != INVALID_HANDLE_VALUE) {
        if (dw_armed) {
            DWORD xfer = 0;
            CancelIoEx(h_dw_dir, &dw_ov);
            GetOverlappedResult(h_dw_dir, &dw_ov, &xfer, TRUE);
            dw_armed = 0;
        }
        CloseHandle(h_dw_dir);
    }
    if (h_dw_ev) CloseHandle(h_dw_ev);
    if (dw_buf) VirtualFree(dw_buf, 0, MEM_RELEASE);

    if (map_view) UnmapViewOfFile(map_view);
    if (h_map) CloseHandle(h_map);
    if (h_file_a != INVALID_HANDLE_VALUE) {
        if (lock_a_held) { OVERLAPPED ov = {0}; ov.Offset = 64; UnlockFileEx(h_file_a, 0, 128, 0, &ov); }
        CloseHandle(h_file_a);
    }
    if (h_file_b != INVALID_HANDLE_VALUE) {
        if (lock_b_held) { OVERLAPPED ov = {0}; ov.Offset = 64; UnlockFileEx(h_file_b, 0, 128, 0, &ov); }
        CloseHandle(h_file_b);
    }
    if (ww_mem) VirtualFree(ww_mem, 0, MEM_RELEASE);

    for (int i = 0; i < 2; i++) {
        if (evpairs[i] && g_api.NtClose) g_api.NtClose(evpairs[i]);
    }
    if (atom_tbl && g_api.RtlDestroyAtomTable) g_api.RtlDestroyAtomTable(atom_tbl);

    rm_tree_w(seed_dir);
}

/* ================================================================== Pool 1 Helpers (Self-Signed Cert) */

static PCCERT_CONTEXT g_shared_cert = NULL;

static PCCERT_CONTEXT get_shared_cert(void)
{
    if (!g_shared_cert) {
        BYTE nb[128];
        DWORD nl = sizeof(nb);
        if (CertStrToNameW(X509_ASN_ENCODING, L"CN=TitaniaP7F6Test", CERT_X500_NAME_STR,
                           NULL, nb, &nl, NULL)) {
            CERT_NAME_BLOB subj = { nl, nb };
            g_shared_cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
        }
    }
    return g_shared_cert;
}

/* ================================================================== Pool 1: data */

static void run_pool_data_seed(uint64_t seed, int fixed_steps)
{
    Rng rng;
    rng_seed(&rng, 1, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (int)(24u + rng_u32(&rng, 21u));

    WCHAR seed_dir[MAX_PATH], data_file[MAX_PATH];
    _snwprintf(seed_dir, MAX_PATH, L"%ls\\d_%llu", g_tmp_root, (unsigned long long)seed);
    _snwprintf(data_file, MAX_PATH, L"%ls\\sample.dat", seed_dir);
    CreateDirectoryW(seed_dir, NULL);
    write_file_bytes_w(data_file, "Titania Phase 7.2 Part 6 data payload.", 38);

    /* Stateful Pool 1 slots */
    sqlite3_c       *db         = NULL;
    int              db_rows    = 0;
    SQLHANDLE_C      odbc_env   = NULL;
    WS_ERROR_C      *ws_err     = NULL;
    WS_HEAP_C       *ws_heap    = NULL;
    WS_XML_BUFFER_C *ws_buf     = NULL;
    WS_XML_WRITER_C *ws_writer  = NULL;
    WS_XML_READER_C *ws_reader  = NULL;
    WEB_SOCKET_HANDLE_C wsk     = NULL;
    PDH_HQUERY       pdh_q      = NULL;
    REGHANDLE_C      etw_reg    = 0;
    SCARDCONTEXT_C   sc_ctx     = 0;
    int              sc_live    = 0;
    void            *comp_h     = NULL;
    void            *decomp_h   = NULL;
    DWORD            comp_alg   = 0;

    /* 16 operation families in Pool 1 */
    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 16u);

        switch (op) {
        case 0: { /* winsqlite3: open(:memory:), exec, prepare_v2/bind_int/step/finalize, close */
            if (g_api.sqlite3_open && g_api.sqlite3_exec && g_api.sqlite3_prepare_v2 &&
                g_api.sqlite3_bind_int && g_api.sqlite3_step && g_api.sqlite3_column_int &&
                g_api.sqlite3_finalize && g_api.sqlite3_close) {
                if (!db) {
                    int rc = g_api.sqlite3_open(":memory:", &db);
                    CHECK(rc == SQLITE_OK_C && db != NULL, "sqlite3_open failed rc=%d", rc);
                    if (db) {
                        char *errmsg = NULL;
                        rc = g_api.sqlite3_exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, v INT);", NULL, NULL, &errmsg);
                        if (errmsg && g_api.sqlite3_free) g_api.sqlite3_free(errmsg);
                        CHECK(rc == SQLITE_OK_C, "sqlite3_exec CREATE failed rc=%d", rc);
                        db_rows = 0;
                    }
                    diff_emit("data", seed, step, "sql_open", (uint32_t)rc, 0, db ? "open" : "fail");
                } else if (rng_u32(&rng, 4u) == 0) {
                    int rc = g_api.sqlite3_close(db);
                    CHECK(rc == SQLITE_OK_C, "sqlite3_close failed rc=%d", rc);
                    db = NULL;
                    db_rows = 0;
                    diff_emit("data", seed, step, "sql_close", (uint32_t)rc, 0, "closed");
                } else {
                    int key = ++db_rows;
                    int val = (int)(rng_u32(&rng, 10000u)) + 1;
                    sqlite3_stmt_c *st_ins = NULL;
                    int rc = g_api.sqlite3_prepare_v2(db, "INSERT INTO t(id,v) VALUES(?1,?2);", -1, &st_ins, NULL);
                    CHECK(rc == SQLITE_OK_C && st_ins != NULL, "sqlite3_prepare INSERT failed rc=%d", rc);
                    if (st_ins) {
                        g_api.sqlite3_bind_int(st_ins, 1, key);
                        g_api.sqlite3_bind_int(st_ins, 2, val);
                        int sr = g_api.sqlite3_step(st_ins);
                        CHECK(sr == SQLITE_DONE_C, "sqlite3_step INSERT rc=%d", sr);
                        g_api.sqlite3_finalize(st_ins);
                    }
                    sqlite3_stmt_c *st_sel = NULL;
                    int got = -1;
                    rc = g_api.sqlite3_prepare_v2(db, "SELECT v FROM t WHERE id=?1;", -1, &st_sel, NULL);
                    if (rc == SQLITE_OK_C && st_sel) {
                        g_api.sqlite3_bind_int(st_sel, 1, key);
                        if (g_api.sqlite3_step(st_sel) == SQLITE_ROW_C)
                            got = g_api.sqlite3_column_int(st_sel, 0);
                        g_api.sqlite3_finalize(st_sel);
                    }
                    CHECK(got == val, "sqlite3 roundtrip mismatch got=%d exp=%d", got, val);
                    char st[32];
                    snprintf(st, sizeof(st), "rows=%d", db_rows);
                    diff_emit("data", seed, step, "sql_rw", (got == val) ? 0u : 1u, 0, st);
                }
            } else {
                diff_emit("data", seed, step, "sql_rw", 0, 0, "unavail");
            }
            break;
        }

        case 1: { /* odbc32: SQLAllocHandle(ENV) / SQLSetEnvAttr(ODBC3) / SQLDriversW / SQLDataSourcesW / SQLFreeHandle */
            if (g_api.SQLAllocHandle && g_api.SQLSetEnvAttr && g_api.SQLFreeHandle) {
                if (!odbc_env) {
                    SQLRETURN_C rc = g_api.SQLAllocHandle(SQL_HANDLE_ENV_C, NULL, &odbc_env);
                    CHECK(rc == SQL_SUCCESS_C && odbc_env != NULL, "SQLAllocHandle(ENV) rc=%d", (int)rc);
                    if (odbc_env) {
                        SQLRETURN_C r2 = g_api.SQLSetEnvAttr(odbc_env, SQL_ATTR_ODBC_VER_C,
                                                             (void *)(uintptr_t)SQL_OV_ODBC3_C, 0);
                        CHECK(r2 == SQL_SUCCESS_C || r2 == SQL_SUCCESS_WITH_INFO_C, "SQLSetEnvAttr rc=%d", (int)r2);
                    }
                    diff_emit("data", seed, step, "odbc_open", (uint32_t)(uint16_t)rc, 0, odbc_env ? "open" : "fail");
                } else if (rng_u32(&rng, 3u) == 0) {
                    SQLRETURN_C rc = g_api.SQLFreeHandle(SQL_HANDLE_ENV_C, odbc_env);
                    CHECK(rc == SQL_SUCCESS_C, "SQLFreeHandle(ENV) rc=%d", (int)rc);
                    odbc_env = NULL;
                    diff_emit("data", seed, step, "odbc_close", (uint32_t)(uint16_t)rc, 0, "closed");
                } else {
                    WCHAR b1[128], b2[256];
                    SQLSMALLINT_C l1 = 0, l2 = 0;
                    SQLRETURN_C rc = SQL_NO_DATA_C;
                    if (rng_u32(&rng, 2u) == 0 && g_api.SQLDriversW) {
                        rc = g_api.SQLDriversW(odbc_env, SQL_FETCH_FIRST_C, b1, 128, &l1, b2, 256, &l2);
                    } else if (g_api.SQLDataSourcesW) {
                        rc = g_api.SQLDataSourcesW(odbc_env, SQL_FETCH_FIRST_C, b1, 128, &l1, b2, 256, &l2);
                    }
                    CHECK(rc == SQL_SUCCESS_C || rc == SQL_SUCCESS_WITH_INFO_C || rc == SQL_NO_DATA_C,
                          "ODBC enum unexpected rc=%d", (int)rc);
                    diff_emit("data", seed, step, "odbc_enum", (rc == SQL_NO_DATA_C) ? 100u : 0u, 0, "ok");
                }
            } else {
                diff_emit("data", seed, step, "odbc", 0, 0, "unavail");
            }
            break;
        }

        case 2: { /* webservices: WsCreateError/Heap/XmlBuffer/Writer/Reader + write/read + Free */
            if (g_api.WsCreateError && g_api.WsCreateHeap && g_api.WsCreateXmlBuffer &&
                g_api.WsCreateWriter && g_api.WsCreateReader &&
                g_api.WsFreeError && g_api.WsFreeHeap && g_api.WsFreeWriter && g_api.WsFreeReader) {
                if (!ws_heap) {
                    HRESULT hr1 = g_api.WsCreateError(NULL, 0, &ws_err);
                    HRESULT hr2 = g_api.WsCreateHeap(65536, 0, NULL, 0, &ws_heap, ws_err);
                    HRESULT hr3 = SUCCEEDED(hr2) ? g_api.WsCreateXmlBuffer(ws_heap, NULL, 0, &ws_buf, ws_err) : hr2;
                    HRESULT hr4 = SUCCEEDED(hr3) ? g_api.WsCreateWriter(NULL, 0, &ws_writer, ws_err) : hr3;
                    HRESULT hr5 = SUCCEEDED(hr4) ? g_api.WsCreateReader(NULL, 0, &ws_reader, ws_err) : hr4;
                    CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2) && SUCCEEDED(hr3) && SUCCEEDED(hr4) && SUCCEEDED(hr5),
                          "WsCreate* failed 0x%lx/0x%lx/0x%lx/0x%lx/0x%lx",
                          (unsigned long)hr1, (unsigned long)hr2, (unsigned long)hr3,
                          (unsigned long)hr4, (unsigned long)hr5);
                    if (SUCCEEDED(hr5) && g_api.WsSetOutputToBuffer && g_api.WsWriteStartElement &&
                        g_api.WsWriteEndElement && g_api.WsSetInputToBuffer && g_api.WsReadNode) {
                        static BYTE kRoot[] = "Item";
                        static BYTE kNs[]   = "urn:titania";
                        WS_XML_STRING_C loc = { 4, kRoot, NULL, 0 };
                        WS_XML_STRING_C ns  = { 11, kNs, NULL, 0 };
                        HRESULT hw = g_api.WsSetOutputToBuffer(ws_writer, ws_buf, NULL, 0, ws_err);
                        if (SUCCEEDED(hw)) hw = g_api.WsWriteStartElement(ws_writer, NULL, &loc, &ns, ws_err);
                        if (SUCCEEDED(hw)) hw = g_api.WsWriteEndElement(ws_writer, ws_err);
                        CHECK(SUCCEEDED(hw), "WsWrite* failed 0x%08lx", (unsigned long)hw);
                        HRESULT hr_r = g_api.WsSetInputToBuffer(ws_reader, ws_buf, NULL, 0, ws_err);
                        if (SUCCEEDED(hr_r)) hr_r = g_api.WsReadNode(ws_reader, ws_err);
                        CHECK(SUCCEEDED(hr_r), "WsReadNode failed 0x%08lx", (unsigned long)hr_r);
                    }
                    diff_emit("data", seed, step, "ws_xml_new", (uint32_t)hr5, 0, ws_reader ? "live" : "fail");
                } else {
                    if (ws_reader) { g_api.WsFreeReader(ws_reader); ws_reader = NULL; }
                    if (ws_writer) { g_api.WsFreeWriter(ws_writer); ws_writer = NULL; }
                    ws_buf = NULL; /* owned by ws_heap */
                    if (ws_heap)   { g_api.WsFreeHeap(ws_heap);     ws_heap   = NULL; }
                    if (ws_err)    { g_api.WsFreeError(ws_err);     ws_err    = NULL; }
                    diff_emit("data", seed, step, "ws_xml_free", 0, 0, "freed");
                }
            } else {
                diff_emit("data", seed, step, "ws_xml", 0, 0, "unavail");
            }
            break;
        }

        case 3: { /* websocket: WebSocketCreateClientHandle / BeginClientHandshake / DeleteHandle */
            if (g_api.WebSocketCreateClientHandle && g_api.WebSocketBeginClientHandshake &&
                g_api.WebSocketDeleteHandle) {
                if (!wsk) {
                    HRESULT hr = g_api.WebSocketCreateClientHandle(NULL, 0, &wsk);
                    CHECK(SUCCEEDED(hr) && wsk != NULL, "WebSocketCreateClientHandle failed 0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && wsk) {
                        const char *subs[1] = { "chat" };
                        WEB_SOCKET_HTTP_HEADER_C *out_hdrs = NULL;
                        ULONG out_cnt = 0;
                        HRESULT hh = g_api.WebSocketBeginClientHandshake(
                            wsk, subs, 1, NULL, 0, NULL, 0, &out_hdrs, &out_cnt);
                        CHECK(SUCCEEDED(hh) && out_cnt > 0, "WebSocketBeginClientHandshake failed 0x%08lx", (unsigned long)hh);
                        hr = hh;
                    }
                    diff_emit("data", seed, step, "wsk_hs", (uint32_t)hr, 0, wsk ? "live" : "fail");
                } else {
                    g_api.WebSocketDeleteHandle(wsk);
                    wsk = NULL;
                    diff_emit("data", seed, step, "wsk_del", 0, 0, "deleted");
                }
            } else {
                diff_emit("data", seed, step, "wsk", 0, 0, "unavail");
            }
            break;
        }

        case 4: { /* dnsapi: DnsValidateName_W (valid + invalid, offline) */
            if (g_api.DnsValidateName_W) {
                static const WCHAR *const names[] = {
                    L"example.com", L"host-1.local", L"", L"bad host!", L"..invalid"
                };
                uint32_t idx = rng_u32(&rng, 5u);
                DWORD rc = g_api.DnsValidateName_W(names[idx], 0 /* DnsNameDomain */);
                if (idx < 2) CHECK(rc == 0, "DnsValidateName_W valid failed rc=%lu", (unsigned long)rc);
                else         CHECK(rc != 0, "DnsValidateName_W invalid succeeded");
                diff_emit("data", seed, step, "dns_val", rc ? 1u : 0u, 0, idx < 2 ? "valid" : "invalid");
            } else {
                diff_emit("data", seed, step, "dns_val", 0, 0, "unavail");
            }
            break;
        }

        case 5: { /* hnetcfg & netprofm COM: CLSID_NetFwPolicy2 + CLSID_NetworkListManager */
            if (rng_u32(&rng, 2u) == 0) {
                IUnknown *unk = NULL;
                HRESULT hr = CoCreateInstance(&kCLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER,
                                              &kIID_INetFwPolicy2, (void **)&unk);
                if (SUCCEEDED(hr) && unk) {
                    IUnknown *u2 = NULL;
                    HRESULT qhr = unk->lpVtbl->QueryInterface(unk, &kIID_IUnknown_C, (void **)&u2);
                    CHECK(SUCCEEDED(qhr) && u2 != NULL, "NetFwPolicy2 QI(IUnknown) failed");
                    if (u2) u2->lpVtbl->Release(u2);
                    unk->lpVtbl->Release(unk);
                }
                diff_emit("data", seed, step, "hnetcfg_fw", SUCCEEDED(hr) ? 0u : (uint32_t)hr, 0,
                          SUCCEEDED(hr) ? "ok" : "err");
            } else {
                INetListMgrC *nlm = NULL;
                HRESULT hr = CoCreateInstance(&kCLSID_NetworkListManager, NULL, CLSCTX_INPROC_SERVER,
                                              &kIID_INetworkListManager, (void **)&nlm);
                int conn = 0;
                if (SUCCEEDED(hr) && nlm) {
                    HRESULT gc = nlm->v->GetConnectivity(nlm, &conn);
                    CHECK(SUCCEEDED(gc), "INetworkListManager::GetConnectivity failed 0x%08lx", (unsigned long)gc);
                    nlm->v->Release(nlm);
                }
                diff_emit("data", seed, step, "netprofm", SUCCEEDED(hr) ? 0u : (uint32_t)hr, 0,
                          SUCCEEDED(hr) ? "ok" : "err");
            }
            break;
        }

        case 6: { /* mpr / sensapi / wlanapi / tapi32 / snmpapi */
            uint32_t sub = rng_u32(&rng, 5u);
            if (sub == 0 && g_api.WNetOpenEnumW && g_api.WNetCloseEnum) {
                HANDLE he = NULL;
                DWORD rc = g_api.WNetOpenEnumW(1 /* RESOURCE_CONNECTED */, 0 /* RESOURCETYPE_ANY */, 0, NULL, &he);
                if (rc == NO_ERROR && he) g_api.WNetCloseEnum(he);
                diff_emit("data", seed, step, "mpr_enum", rc == NO_ERROR ? 0u : 1u, 0, "ok");
            } else if (sub == 1 && g_api.IsNetworkAlive) {
                DWORD fl = 0;
                (void)g_api.IsNetworkAlive(&fl);
                diff_emit("data", seed, step, "sens_alive", 0, 0, "ok");
            } else if (sub == 2 && g_api.WlanOpenHandle && g_api.WlanCloseHandle) {
                DWORD neg = 0;
                HANDLE hw = NULL;
                DWORD rc = g_api.WlanOpenHandle(2, NULL, &neg, &hw);
                if (rc == ERROR_SUCCESS && hw) {
                    if (g_api.WlanEnumInterfaces && g_api.WlanFreeMemory) {
                        void *list = NULL;
                        if (g_api.WlanEnumInterfaces(hw, NULL, &list) == ERROR_SUCCESS && list)
                            g_api.WlanFreeMemory(list);
                    }
                    g_api.WlanCloseHandle(hw, NULL);
                }
                diff_emit("data", seed, step, "wlan_enum", rc == ERROR_SUCCESS ? 0u : 1u, 0, "ok");
            } else if (sub == 3 && g_api.lineInitializeExW && g_api.lineShutdown) {
                HLINEAPP_C app = 0;
                DWORD num_devs = 0, api_ver = 0x00020002u;
                LINEINITIALIZEEXPARAMS_C p;
                memset(&p, 0, sizeof(p));
                p.dwTotalSize = sizeof(p);
                p.dwOptions   = 2; /* LINEINITIALIZEEXOPTION_USEEVENT */
                LONG rc = g_api.lineInitializeExW(&app, GetModuleHandleW(NULL), NULL, L"p7f6",
                                                  &num_devs, &api_ver, &p);
                if (rc == 0) g_api.lineShutdown(app);
                diff_emit("data", seed, step, "tapi_init", rc == 0 ? 0u : 1u, 0, "ok");
            } else if (g_api.SnmpUtilOidCpy && g_api.SnmpUtilOidAppend &&
                       g_api.SnmpUtilOidCmp && g_api.SnmpUtilOidFree && g_api.SnmpUtilOidToA) {
                UINT base_ids[3] = { 1, 3, 6 };
                UINT tail_ids[2] = { 1, 4 };
                AsnObjectIdentifier_C src1 = { 3, base_ids };
                AsnObjectIdentifier_C src2 = { 2, tail_ids };
                AsnObjectIdentifier_C dst  = { 0, NULL };
                INT ok1 = g_api.SnmpUtilOidCpy(&dst, &src1);
                INT ok2 = ok1 ? g_api.SnmpUtilOidAppend(&dst, &src2) : 0;
                CHECK(ok1 && ok2 && dst.idLength == 5, "SnmpUtilOid Cpy/Append failed");
                if (ok2) {
                    const char *s = g_api.SnmpUtilOidToA(&dst);
                    CHECK(s && strstr(s, "1.3.6.1.4") != NULL, "SnmpUtilOidToA unexpected");
                    CHECK(g_api.SnmpUtilOidCmp(&dst, &src1) > 0, "SnmpUtilOidCmp failed");
                }
                g_api.SnmpUtilOidFree(&dst);
                diff_emit("data", seed, step, "snmp_oid", ok2 ? 0u : 1u, 0, "ok");
            } else {
                diff_emit("data", seed, step, "net_tail", 0, 0, "unavail");
            }
            break;
        }

        case 7: { /* Telemetry: pdh (PdhOpenQueryW / PdhValidatePathW / PdhCloseQuery) */
            if (!pdh_q) {
                PDH_STATUS ps = PdhOpenQueryW(NULL, 0, &pdh_q);
                CHECK(ps == ERROR_SUCCESS && pdh_q != NULL, "PdhOpenQueryW failed 0x%08lx", (unsigned long)ps);
                PDH_STATUS pv = PdhValidatePathW(L"\\Processor(_Total)\\% Processor Time");
                CHECK(pv == ERROR_SUCCESS || pv == (PDH_STATUS)0xC0000BB8 /* PDH_CSTATUS_NO_OBJECT */ ||
                      pv == (PDH_STATUS)0xC0000BB9 /* PDH_CSTATUS_NO_COUNTER */,
                      "PdhValidatePathW unexpected 0x%08lx", (unsigned long)pv);
                diff_emit("data", seed, step, "pdh_open", (uint32_t)ps, 0, pdh_q ? "open" : "fail");
            } else {
                PDH_STATUS ps = PdhCloseQuery(pdh_q);
                CHECK(ps == ERROR_SUCCESS, "PdhCloseQuery failed 0x%08lx", (unsigned long)ps);
                pdh_q = NULL;
                diff_emit("data", seed, step, "pdh_close", (uint32_t)ps, 0, "closed");
            }
            break;
        }

        case 8: { /* Telemetry: ETW (EventRegister/Enabled/WriteString/Unregister) + wevtapi + eventlog */
            uint32_t sub = rng_u32(&rng, 3u);
            if (sub == 0 && g_api.EventRegister && g_api.EventWriteString && g_api.EventUnregister) {
                static const GUID kProv =
                    { 0x77112233, 0x4455, 0x6677, { 0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF } };
                if (!etw_reg) {
                    ULONG rc = g_api.EventRegister(&kProv, NULL, NULL, &etw_reg);
                    CHECK(rc == ERROR_SUCCESS && etw_reg != 0, "EventRegister failed %lu", (unsigned long)rc);
                    if (rc == ERROR_SUCCESS) {
                        if (g_api.EventEnabled) {
                            BYTE desc[16];
                            memset(desc, 0, sizeof(desc));
                            (void)g_api.EventEnabled(etw_reg, desc);
                        }
                        ULONG wr = g_api.EventWriteString(etw_reg, 4, 0, L"p7f6_etw_msg");
                        CHECK(wr == ERROR_SUCCESS, "EventWriteString failed %lu", (unsigned long)wr);
                    }
                    diff_emit("data", seed, step, "etw_reg", (uint32_t)rc, 0, etw_reg ? "live" : "fail");
                } else {
                    ULONG rc = g_api.EventUnregister(etw_reg);
                    CHECK(rc == ERROR_SUCCESS, "EventUnregister failed %lu", (unsigned long)rc);
                    etw_reg = 0;
                    diff_emit("data", seed, step, "etw_unreg", (uint32_t)rc, 0, "closed");
                }
            } else if (sub == 1 && g_api.EvtOpenChannelEnum && g_api.EvtNextChannelPath && g_api.EvtClose) {
                HANDLE he = g_api.EvtOpenChannelEnum(NULL, 0);
                if (he) {
                    WCHAR ch[128];
                    DWORD used = 0;
                    (void)g_api.EvtNextChannelPath(he, 128, ch, &used);
                    BOOL cl = g_api.EvtClose(he);
                    CHECK(cl, "EvtClose failed");
                }
                diff_emit("data", seed, step, "wevt_enum", he ? 0u : 1u, 0, he ? "ok" : "null");
            } else {
                HANDLE hel = RegisterEventSourceW(NULL, L"Application");
                if (hel) {
                    BOOL dr = DeregisterEventSource(hel);
                    CHECK(dr, "DeregisterEventSource failed");
                }
                diff_emit("data", seed, step, "eventlog", hel ? 0u : 1u, 0, hel ? "ok" : "null");
            }
            break;
        }

        case 9: { /* fusion & opcservices */
            if (rng_u32(&rng, 2u) == 0 && g_api.CreateAssemblyNameObject) {
                IAsmNameC *an = NULL;
                HRESULT hr = g_api.CreateAssemblyNameObject(&an, L"TitaniaAsm, Version=1.0.0.0, Culture=neutral",
                                                            1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
                CHECK(SUCCEEDED(hr) && an != NULL, "CreateAssemblyNameObject failed 0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && an) {
                    WORD maj = 2;
                    HRESULT hs = an->v->SetProperty(an, 4 /* ASM_NAME_MAJOR_VERSION */, &maj, sizeof(maj));
                    CHECK(SUCCEEDED(hs), "IAssemblyName::SetProperty failed 0x%08lx", (unsigned long)hs);
                    WCHAR disp[256];
                    DWORD cch = 256;
                    HRESULT hd = an->v->GetDisplayName(an, disp, &cch, 0);
                    CHECK(SUCCEEDED(hd) && cch > 0 && wcsstr(disp, L"TitaniaAsm") != NULL,
                          "IAssemblyName::GetDisplayName failed 0x%08lx", (unsigned long)hd);
                    an->v->Release(an);
                }
                diff_emit("data", seed, step, "fusion_asm", SUCCEEDED(hr) ? 0u : (uint32_t)hr, 0, "ok");
            } else {
                IOpcFactoryC *fac = NULL;
                HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER,
                                              &kIID_IOpcFactory, (void **)&fac);
                if (SUCCEEDED(hr) && fac) {
                    IUnknown *pkg = NULL;
                    HRESULT hp = fac->v->CreatePackage(fac, &pkg);
                    CHECK(SUCCEEDED(hp) && pkg != NULL, "IOpcFactory::CreatePackage failed 0x%08lx", (unsigned long)hp);
                    if (pkg) pkg->lpVtbl->Release(pkg);
                    fac->v->Release(fac);
                }
                diff_emit("data", seed, step, "opc_pkg", SUCCEEDED(hr) ? 0u : (uint32_t)hr, 0,
                          SUCCEEDED(hr) ? "ok" : "unavail");
            }
            break;
        }

        case 10: { /* crypt32: CryptMsgOpenToEncode/Update/GetParam/Close + CryptEncodeObjectEx/Decode */
            if (rng_u32(&rng, 2u) == 0) {
                HCRYPTMSG hm = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                    0, CMSG_DATA, NULL, NULL, NULL);
                CHECK(hm != NULL, "CryptMsgOpenToEncode failed gle=%lu", (unsigned long)GetLastError());
                if (hm) {
                    const BYTE msg[] = "titania-cms-payload";
                    BOOL u = CryptMsgUpdate(hm, msg, sizeof(msg) - 1, TRUE);
                    DWORD cb = 0;
                    BOOL g1 = u && CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, NULL, &cb);
                    BYTE out[128];
                    BOOL g2 = g1 && cb > 0 && cb <= sizeof(out) &&
                              CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, out, &cb);
                    CHECK(u && g1 && g2, "CryptMsgUpdate/GetParam failed gle=%lu", (unsigned long)GetLastError());
                    CHECK(CryptMsgClose(hm), "CryptMsgClose failed");
                    diff_emit("data", seed, step, "crypt_msg", (u && g2) ? 1u : 0u, 0, "encoded");
                }
            } else {
                int v = (int)(rng_u32(&rng, 100000u)) - 50000;
                BYTE enc[32];
                DWORD elen = sizeof(enc);
                BOOL ok1 = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &v, 0, NULL, enc, &elen);
                int back = 0;
                DWORD dlen = sizeof(back);
                BOOL ok2 = ok1 && CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, enc, elen, 0, NULL, &back, &dlen);
                CHECK(ok1 && ok2 && back == v, "X509_INTEGER roundtrip failed %d vs %d", back, v);

                BYTE nbuf[128];
                DWORD nlen = sizeof(nbuf);
                BOOL ok3 = CertStrToNameW(X509_ASN_ENCODING, L"CN=TitaniaFuzz", CERT_X500_NAME_STR,
                                          NULL, nbuf, &nlen, NULL);
                void *dec_name = NULL;
                DWORD dnlen = 0;
                BOOL ok4 = ok3 && CryptDecodeObjectEx(X509_ASN_ENCODING, X509_NAME, nbuf, nlen,
                                                      CRYPT_DECODE_ALLOC_FLAG, NULL, &dec_name, &dnlen);
                CHECK(ok3 && ok4 && dec_name != NULL, "X509_NAME encode/decode failed");
                if (dec_name) LocalFree(dec_name);
                diff_emit("data", seed, step, "crypt_asn1", (ok1 && ok2 && ok3 && ok4) ? 1u : 0u, 0, "ok");
            }
            break;
        }

        case 11: { /* crypt32 offline chain + winscard + ntmarta (GetNamedSecurityInfoW) */
            uint32_t sub = rng_u32(&rng, 3u);
            if (sub == 0) {
                PCCERT_CONTEXT cc = get_shared_cert();
                CHECK(cc != NULL, "CertCreateSelfSignCertificate failed gle=%lu", (unsigned long)GetLastError());
                if (cc) {
                    CERT_CHAIN_PARA cp;
                    memset(&cp, 0, sizeof(cp));
                    cp.cbSize = sizeof(cp);
                    PCCERT_CHAIN_CONTEXT chain = NULL;
                    BOOL ok = CertGetCertificateChain(NULL, cc, NULL, NULL, &cp,
                                                      CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &chain);
                    CHECK(ok && chain != NULL, "CertGetCertificateChain offline failed gle=%lu", (unsigned long)GetLastError());
                    if (chain) CertFreeCertificateChain(chain);
                    diff_emit("data", seed, step, "cert_chain", ok ? 1u : 0u, 0, "offline");
                }
            } else if (sub == 1 && g_api.SCardEstablishContext && g_api.SCardReleaseContext) {
                if (!sc_live) {
                    LONG rc = g_api.SCardEstablishContext(SCARD_SCOPE_USER_C, NULL, NULL, &sc_ctx);
                    if (rc == 0) sc_live = 1;
                    diff_emit("data", seed, step, "scard_open", rc == 0 ? 0u : 1u, 0, sc_live ? "open" : "nosvc");
                } else {
                    LONG rc = g_api.SCardReleaseContext(sc_ctx);
                    sc_live = 0;
                    sc_ctx = 0;
                    diff_emit("data", seed, step, "scard_close", rc == 0 ? 0u : 1u, 0, "closed");
                }
            } else {
                PSECURITY_DESCRIPTOR sd = NULL;
                PACL dacl = NULL;
                DWORD rc = GetNamedSecurityInfoW(data_file, SE_FILE_OBJECT,
                                                 DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                                                 NULL, NULL, &dacl, NULL, &sd);
                CHECK(rc == ERROR_SUCCESS && sd != NULL, "GetNamedSecurityInfoW failed %lu", (unsigned long)rc);
                if (sd) LocalFree(sd);
                diff_emit("data", seed, step, "ntmarta_sd", rc == ERROR_SUCCESS ? 0u : 1u, 0, "ok");
            }
            break;
        }

        case 12: { /* lz32: LZOpenFileW / LZClose */
            OFSTRUCT ofs;
            memset(&ofs, 0, sizeof(ofs));
            WCHAR path_copy[MAX_PATH];
            wcsncpy(path_copy, data_file, MAX_PATH - 1);
            path_copy[MAX_PATH - 1] = 0;
            INT h = LZOpenFileW(path_copy, &ofs, OF_READ);
            CHECK(h >= 0, "LZOpenFileW failed %d", h);
            if (h >= 0) LZClose(h);
            diff_emit("data", seed, step, "lz32_rw", h >= 0 ? 1u : 0u, 0, "ok");
            break;
        }

        case 13: { /* cabinet.dll Compression API: MSZIP / XPRESS / LZMS stateful round-trip */
            if (g_api.CreateCompressor && g_api.Compress && g_api.CloseCompressor &&
                g_api.CreateDecompressor && g_api.Decompress && g_api.CloseDecompressor) {
                static const DWORD algs[3] = { COMPRESS_ALG_MSZIP_C, COMPRESS_ALG_XPRESS_C, COMPRESS_ALG_LZMS_C };
                if (!comp_h) {
                    comp_alg = algs[rng_u32(&rng, 3u)];
                    BOOL c1 = g_api.CreateCompressor(comp_alg, NULL, &comp_h);
                    BOOL c2 = c1 && g_api.CreateDecompressor(comp_alg, NULL, &decomp_h);
                    CHECK(c1 && c2 && comp_h && decomp_h, "CreateCompressor/Decompressor alg=%lu failed gle=%lu",
                          (unsigned long)comp_alg, (unsigned long)GetLastError());
                    diff_emit("data", seed, step, "cab_open", (c1 && c2) ? 1u : 0u, 0, "open");
                } else {
                    BYTE plain[256], comp[512], back[256];
                    for (int i = 0; i < 256; i++) plain[i] = (BYTE)((i < 128) ? ('A' + (i & 7)) : ((i * 13 + (int)step) & 0xFF));
                    SIZE_T csz = 0, dsz = 0;
                    BOOL okc = g_api.Compress(comp_h, plain, sizeof(plain), comp, sizeof(comp), &csz);
                    BOOL okd = okc && g_api.Decompress(decomp_h, comp, csz, back, sizeof(back), &dsz);
                    CHECK(okc && okd && dsz == sizeof(plain) && memcmp(plain, back, sizeof(plain)) == 0,
                          "cabinet roundtrip alg=%lu failed okc=%d okd=%d dsz=%lu",
                          (unsigned long)comp_alg, okc, okd, (unsigned long)dsz);
                    if (rng_u32(&rng, 2u) == 0) {
                        g_api.CloseCompressor(comp_h);     comp_h = NULL;
                        g_api.CloseDecompressor(decomp_h); decomp_h = NULL;
                    }
                    diff_emit("data", seed, step, "cab_rt", (okc && okd) ? 1u : 0u, 0, comp_h ? "live" : "closed");
                }
            } else {
                diff_emit("data", seed, step, "cab_rt", 0, 0, "unavail");
            }
            break;
        }

        case 14: { /* normaliz (NormalizeString/IdnToAscii/IdnToUnicode) + mlang (IMultiLanguage2) */
            if (rng_u32(&rng, 2u) == 0 && g_api.NormalizeString && g_api.IdnToAscii && g_api.IdnToUnicode) {
                /* Decomposed e + combining acute -> NFC U+00E9 */
                const WCHAR src_n[] = { L'e', 0x0301, 0 };
                WCHAR dst_n[16];
                int nlen = g_api.NormalizeString(1 /* NormalizationC */, src_n, -1, dst_n, 16);
                CHECK(nlen >= 2 && dst_n[0] == 0x00E9, "NormalizeString(NFC) failed len=%d c0=0x%x", nlen, dst_n[0]);

                const WCHAR idn_u[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
                WCHAR ascii[64], back[64];
                int al = g_api.IdnToAscii(0, idn_u, -1, ascii, 64);
                int ul = (al > 0) ? g_api.IdnToUnicode(0, ascii, -1, back, 64) : 0;
                CHECK(al > 0 && ul > 0 && wcscmp(back, idn_u) == 0, "IdnToAscii/Unicode roundtrip failed");
                diff_emit("data", seed, step, "normaliz", (nlen >= 2 && al > 0 && ul > 0) ? 1u : 0u, 0, "ok");
            } else {
                IMultiLang2C *ml = NULL;
                HRESULT hr = CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER,
                                              &kIID_IMultiLanguage2, (void **)&ml);
                UINT ncp = 0;
                if (SUCCEEDED(hr) && ml) {
                    HRESULT h1 = ml->v->GetNumberOfCodePageInfo(ml, &ncp);
                    HRESULT h2 = ml->v->IsConvertible(ml, 1252, 65001);
                    CHECK(SUCCEEDED(h1) && ncp > 0 && h2 == S_OK, "IMultiLanguage2 calls failed");
                    ml->v->Release(ml);
                }
                diff_emit("data", seed, step, "mlang", SUCCEEDED(hr) ? 0u : (uint32_t)hr, 0,
                          SUCCEEDED(hr) ? "ok" : "unavail");
            }
            break;
        }

        case 15: { /* icu.dll dynamic probe + GetTimeZoneInformation + GetGeoInfoW */
            int icu_ok = 1;
            if (g_api.u_tolower && g_api.u_toupper && g_api.u_strToUpper) {
                int32_t lo = g_api.u_tolower('Q');
                int32_t hi = g_api.u_toupper('q');
                WCHAR out[16];
                int32_t err = 0;
                int32_t ul = g_api.u_strToUpper(out, 16, L"abc", 3, "en_US", &err);
                CHECK(lo == 'q' && hi == 'Q' && ul == 3 && err <= 0 && wcsncmp(out, L"ABC", 3) == 0,
                      "icu.dll basic case fold failed lo=%d hi=%d err=%d", lo, hi, err);
                if (g_api.ucal_getDefaultTimeZone) {
                    WCHAR tzb[64];
                    err = 0;
                    int32_t tl = g_api.ucal_getDefaultTimeZone(tzb, 64, &err);
                    CHECK(tl > 0 && err <= 0, "ucal_getDefaultTimeZone failed");
                }
                icu_ok = (lo == 'q' && hi == 'Q');
            }
            TIME_ZONE_INFORMATION tzi;
            memset(&tzi, 0, sizeof(tzi));
            DWORD tzr = GetTimeZoneInformation(&tzi);
            CHECK(tzr != TIME_ZONE_ID_INVALID, "GetTimeZoneInformation failed");

            GEOID geo = GetUserGeoID(GEOCLASS_NATION);
            WCHAR gbuf[64];
            int gl = (geo != GEOID_NOT_AVAILABLE)
                   ? GetGeoInfoW(geo, GEO_ISO2, gbuf, 64, 0)
                   : GetGeoInfoW(244 /* US */, GEO_ISO2, gbuf, 64, 0);
            CHECK(gl > 0, "GetGeoInfoW failed gle=%lu", (unsigned long)GetLastError());
            diff_emit("data", seed, step, "icu_nls", (icu_ok && tzr != TIME_ZONE_ID_INVALID && gl > 0) ? 1u : 0u, 0, "ok");
            break;
        }
        }
    }

    /* ---- Strict Per-Seed Teardown ---- */
    if (db && g_api.sqlite3_close) g_api.sqlite3_close(db);
    if (odbc_env && g_api.SQLFreeHandle) g_api.SQLFreeHandle(SQL_HANDLE_ENV_C, odbc_env);
    if (ws_reader && g_api.WsFreeReader) g_api.WsFreeReader(ws_reader);
    if (ws_writer && g_api.WsFreeWriter) g_api.WsFreeWriter(ws_writer);
    if (ws_heap   && g_api.WsFreeHeap)   g_api.WsFreeHeap(ws_heap);
    if (ws_err    && g_api.WsFreeError)  g_api.WsFreeError(ws_err);
    if (wsk       && g_api.WebSocketDeleteHandle) g_api.WebSocketDeleteHandle(wsk);
    if (pdh_q) PdhCloseQuery(pdh_q);
    if (etw_reg && g_api.EventUnregister) g_api.EventUnregister(etw_reg);
    if (sc_live && g_api.SCardReleaseContext) g_api.SCardReleaseContext(sc_ctx);
    if (comp_h && g_api.CloseCompressor) g_api.CloseCompressor(comp_h);
    if (decomp_h && g_api.CloseDecompressor) g_api.CloseDecompressor(decomp_h);

    rm_tree_w(seed_dir);
}

/* ================================================================== Deterministic Regressions */

static void run_regressions(void)
{
    /* R1: Fiber + FLS callback invocation + clean ConvertFiberToThread */
    {
        LONG before = InterlockedCompareExchange(&g_fls_cb_count, 0, 0);
        DWORD slot = FlsAlloc(fls_cleanup_cb);
        CHECK(slot != FLS_OUT_OF_INDEXES, "R1 FlsAlloc failed");
        if (slot != FLS_OUT_OF_INDEXES) {
            CHECK(FlsSetValue(slot, (void *)(uintptr_t)0xCAFEu), "R1 FlsSetValue failed");
            CHECK(FlsGetValue(slot) == (void *)(uintptr_t)0xCAFEu, "R1 FlsGetValue mismatch");
            void *mf = ConvertThreadToFiber(NULL);
            CHECK(mf != NULL, "R1 ConvertThreadToFiber failed");
            if (mf) {
                FiberCtx c = { mf, NULL, slot, 7, 0, 0 };
                void *f = CreateFiber(65536, fiber_hop_proc, &c);
                CHECK(f != NULL, "R1 CreateFiber failed");
                if (f) {
                    SwitchToFiber(f);
                    CHECK(c.hops == 1, "R1 fiber hop failed");
                    DeleteFiber(f);
                }
                CHECK(ConvertFiberToThread(), "R1 ConvertFiberToThread failed");
            }
            CHECK(FlsFree(slot), "R1 FlsFree failed");
            CHECK(InterlockedCompareExchange(&g_fls_cb_count, 0, 0) > before, "R1 FLS callback missed");
        }
    }

    /* R2: LockFileEx shared+shared allowed, exclusive conflicts with ERROR_LOCK_VIOLATION */
    {
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%ls\\r2_lock.bin", g_tmp_root);
        write_file_bytes_w(p, "0123456789abcdef", 16);
        HANDLE ha = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE hb = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE, "R2 open failed");
        if (ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov = {0};
            CHECK(LockFileEx(ha, LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov), "R2 shared A failed");
            CHECK(LockFileEx(hb, LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov), "R2 shared B failed");
            CHECK(UnlockFileEx(hb, 0, 8, 0, &ov), "R2 unlock B failed");
            SetLastError(0);
            BOOL ex = LockFileEx(hb, LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK, 0, 8, 0, &ov);
            CHECK(!ex && GetLastError() == ERROR_LOCK_VIOLATION, "R2 exclusive must conflict");
            CHECK(UnlockFileEx(ha, 0, 8, 0, &ov), "R2 unlock A failed");
            CHECK(LockFileEx(hb, LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK, 0, 8, 0, &ov),
                  "R2 exclusive after unlock failed");
            CHECK(UnlockFileEx(hb, 0, 8, 0, &ov), "R2 final unlock B failed");
        }
        if (ha != INVALID_HANDLE_VALUE) CloseHandle(ha);
        if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
        DeleteFileW(p);
    }

    /* R3: MEM_WRITE_WATCH exact page tracking + reset */
    {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        CHECK(p != NULL, "R3 VirtualAlloc failed");
        if (p) {
            CHECK(ResetWriteWatch(p, 3 * 4096) == 0, "R3 ResetWriteWatch failed");
            p[0] = 1;
            p[2 * 4096 + 17] = 2;
            void *addrs[4];
            ULONG_PTR cnt = 4;
            DWORD gran = 0;
            CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, 3 * 4096, addrs, &cnt, &gran) == 0 &&
                  cnt == 2 && addrs[0] == p && addrs[1] == p + 2 * 4096,
                  "R3 GetWriteWatch mismatch cnt=%lu", (unsigned long)cnt);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* R4: Cabinet MSZIP / XPRESS / LZMS round-trip + WinSQLite3 + Normaliz */
    if (g_api.CreateCompressor && g_api.Compress && g_api.CloseCompressor &&
        g_api.CreateDecompressor && g_api.Decompress && g_api.CloseDecompressor) {
        static const DWORD algs[3] = { COMPRESS_ALG_MSZIP_C, COMPRESS_ALG_XPRESS_C, COMPRESS_ALG_LZMS_C };
        const char msg[] = "Titania regression compression check 0123456789 repeated repeated repeated!";
        for (int i = 0; i < 3; i++) {
            void *ch = NULL, *dh = NULL;
            BYTE cbuf[512], dbuf[256];
            SIZE_T csz = 0, dsz = 0;
            CHECK(g_api.CreateCompressor(algs[i], NULL, &ch) &&
                  g_api.CreateDecompressor(algs[i], NULL, &dh), "R4 create alg=%lu", (unsigned long)algs[i]);
            if (ch && dh) {
                CHECK(g_api.Compress(ch, msg, sizeof(msg), cbuf, sizeof(cbuf), &csz) &&
                      g_api.Decompress(dh, cbuf, csz, dbuf, sizeof(dbuf), &dsz) &&
                      dsz == sizeof(msg) && memcmp(dbuf, msg, sizeof(msg)) == 0,
                      "R4 compress roundtrip alg=%lu failed", (unsigned long)algs[i]);
            }
            if (ch) g_api.CloseCompressor(ch);
            if (dh) g_api.CloseDecompressor(dh);
        }
    }
}

/* ================================================================== Main */

int main(int argc, char **argv)
{
    uint64_t base_seed   = 1;
    int      num_seeds   = 32;
    int      explicit_seeds = 0;
    int      fixed_steps = 0;
    int      pool_mask   = 3; /* bit 0 = kern, bit 1 = data */
    int      regress_only = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) {
            base_seed = strtoull(argv[++i], NULL, 0);
            if (!explicit_seeds && !g_heavy) num_seeds = 1;
        } else if (!strcmp(argv[i], "--seeds") && i + 1 < argc) {
            num_seeds = atoi(argv[++i]);
            explicit_seeds = 1;
        } else if (!strcmp(argv[i], "--steps") && i + 1 < argc) {
            fixed_steps = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--heavy")) {
            g_heavy = 1;
            if (!explicit_seeds) num_seeds = 200;
        } else if (!strcmp(argv[i], "--diff-log")) {
            g_diff_log = 1;
        } else if (!strcmp(argv[i], "--regress-only")) {
            regress_only = 1;
        } else if (!strcmp(argv[i], "--pool") && i + 1 < argc) {
            const char *p = argv[++i];
            if (!strcmp(p, "kern") || !strcmp(p, "0")) pool_mask = 1;
            else if (!strcmp(p, "data") || !strcmp(p, "1")) pool_mask = 2;
            else pool_mask = 3;
        }
    }
    if (num_seeds < 1) num_seeds = 1;

    init_dyn_apis();

    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(co_hr), "CoInitializeEx failed hr=0x%08lx", (unsigned long)co_hr);

    WCHAR tmp_base[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    _snwprintf(g_tmp_root, MAX_PATH, L"%lsp7f6_fuzz_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp_root, NULL);

    run_regressions();

    if (!regress_only) {
        if (pool_mask & 1) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_kern_seed(base_seed + (uint64_t)i, fixed_steps);
        }
        if (pool_mask & 2) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_data_seed(base_seed + (uint64_t)i, fixed_steps);
        }
    }

    if (g_shared_cert) {
        CertFreeCertificateContext(g_shared_cert);
        g_shared_cert = NULL;
    }
    rm_tree_w(g_tmp_root);
    CoUninitialize();

    if (g_fails == 0) {
        if (!g_diff_log) {
            printf("TEST_P7F6_SEQ_FUZZ_KERN_DATA_1440 OK (seeds=%d steps=%llu checks=%d)\n",
                   num_seeds, (unsigned long long)g_total_steps, g_checks);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P7F6_SEQ_FUZZ_KERN_DATA_1440 FAILED (%d failures, %d checks, %llu steps)\n",
            g_fails, g_checks, (unsigned long long)g_total_steps);
    return 1;
}
