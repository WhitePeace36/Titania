/*
 * sweep96_oracle.c - Sweep Pack 96: WinSQLite3-DB/MSASN1-CryptXML-WinTrust/
 *                    WEvtAPI-ETW-TDH/SetupAPI-INF-CfgMgr32/DComp-D3D10-DXGI Fuzzer #62
 *
 * Five stateful domains (200 x 5 = 1,000 steps), completely headless and offline:
 *   1. fuzz.winsqlite3_db    (200 steps): winsqlite3.dll (dynamically loaded with WINAPI/__stdcall ABI; :memory:
 *                               open/prepare_v2/bind/step/column/exec/transactions/savepoints/error codes/
 *                               pragmas/incremental blob I/O/backup API/custom scalar functions & collations)
 *   2. fuzz.msasn1_wintrust  (200 steps): msasn1.dll (ASN1_CreateModule/CreateEncoder/CreateDecoder/Encode/Decode/
 *                               BER/DER round-trips & options & corrupt-input errors) + cryptxml.dll
 *                               (CryptXmlFindAlgorithmInfo/GetAlgorithmInfo/OpenToEncode/AddObject/CreateReference/
 *                               DigestReference/SetHMACSecret/Sign/Encode/OpenToDecode/GetStatus/Close) +
 *                               wintrust.dll (offline WinVerifyTrust invalid/null/unsigned/policy GUIDs,
 *                               CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATOpen)
 *   3. fuzz.wevtapi_etw      (200 steps): wevtapi.dll (EvtCreateBookmark/EvtRender bookmark XML,
 *                               EvtCreateRenderContext, EvtOpenPublisherMetadata error paths, EvtFormatMessage
 *                               error paths, EvtGetExtendedStatus, EvtClose) + advapi32.dll (EventRegister/
 *                               Unregister/Enabled/ProviderEnabled/Write/WriteString/WriteTransfer/
 *                               EventActivityIdControl, RegisterTraceGuidsW/UnregisterTraceGuids) + tdh.dll
 *                               (TdhGetEventInformation error paths, TdhFormatProperty primitive formatting)
 *   4. fuzz.setupapi_inf_cm  (200 steps): setupapi.dll (SetupOpenInfFileW on deterministic temp .inf,
 *                               SetupOpenAppendInfFileW, SetupFindFirstLineW/NextLine/NextMatchLineW/
 *                               GetLineByIndexW/GetLineCountW/GetFieldCount/GetStringFieldW/GetIntField/
 *                               GetMultiSzFieldW/GetBinaryField/GetLineTextW, SetupDiCreateDeviceInfoList/
 *                               CreateDeviceInfoW/EnumDeviceInfo/GetDeviceInstanceIdW/Set+GetDeviceRegistryPropertyW/
 *                               DeleteDeviceInfo/DestroyDeviceInfoList, SetupOpenFileQueue/QueueCopyW/QueueDeleteW) +
 *                               cfgmgr32.dll (CM_MapCrToWin32Err, CM_Locate_DevNodeW error paths, CM_Get_DevNode_Status)
 *   5. fuzz.dcomp_d3d10_dxgi (200 steps): dcomp.dll (headless DCompositionCreateDevice/2/3 with NULL rendering device,
 *                               DCompositionCreateSurfaceHandle, visuals/clips/transforms/animations/Commit error paths) +
 *                               d3d10.dll/d3d10_1.dll (D3D10CreateBlob, D3D10StateBlockMask*, D3D10CreateDevice/1
 *                               WARP/NULL/invalid flags & device object creation) + dxgi.dll (CreateDXGIFactory1/2,
 *                               EnumWarpAdapter Vendor/Device/Flags, CheckFeatureSupport, MakeWindowAssociation)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, GPU names/VRAM/LUIDs, host provider counts, timestamps or uninitialized padding.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <winevt.h>
#include <evntprov.h>
#include <evntrace.h>
#include <tdh.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <d3d10_1.h>
#include <d3d10.h>
#include <dxgi1_5.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    size_t i;
    for (i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    o[i] = 0;
}

static void a2a(const char *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = ((unsigned char)s[i] >= 0x20 && (unsigned char)s[i] < 0x7F && s[i] != '\t') ? s[i] : '?';
    o[i] = 0;
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[48], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
        }
    }
}

static WCHAR g_tmp[MAX_PATH];
static HMODULE g_user32;
static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 48) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }
    g_user32 = LoadLibraryA("user32.dll");
    LOAD(g_user32, RegisterClassExW); LOAD(g_user32, UnregisterClassW);
    LOAD(g_user32, CreateWindowExW); LOAD(g_user32, DestroyWindow);
    LOAD(g_user32, DefWindowProcW);
}

static void tmp_path(WCHAR *o, size_t on, const WCHAR *name)
{
    if (!g_tmp[0]) { o[0] = 0; return; }
    _snwprintf(o, on, L"%ls%ls", g_tmp, name);
    o[on - 1] = 0;
}

static int write_temp_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

static LRESULT CALLBACK hidden_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return p_DefWindowProcW ? p_DefWindowProcW(h, m, wp, lp) : 0;
}

/* =========================================================================
 * 1. fuzz.winsqlite3_db: winsqlite3.dll (WINAPI/__stdcall exports & callbacks)
 *    Two :memory: databases (main + backup dst), transactions, nested
 *    savepoints, prepared statements, bind/step/column/reset, incremental
 *    blob I/O, backup API, custom scalar function & collation, PRAGMAs.
 * ========================================================================= */
typedef struct sw_sqlite3 sw_sqlite3;
typedef struct sw_sqlite3_stmt sw_sqlite3_stmt;
typedef struct sw_sqlite3_context sw_sqlite3_context;
typedef struct sw_sqlite3_value sw_sqlite3_value;
typedef struct sw_sqlite3_blob sw_sqlite3_blob;
typedef struct sw_sqlite3_backup sw_sqlite3_backup;

typedef int (WINAPI *SW_SQ_EXEC_CB)(void *, int, char **, char **);
typedef void (WINAPI *SW_SQ_DESTR)(void *);
typedef void (WINAPI *SW_SQ_FUNC)(sw_sqlite3_context *, int, sw_sqlite3_value **);
typedef int (WINAPI *SW_SQ_COLL)(void *, int, const void *, int, const void *);

#define SQ_OK           0
#define SQ_ROW          100
#define SQ_DONE         101
#define SQ_UTF8         1
#define SQ_DETERMINISTIC 0x800
#define SQ_OPEN_RW_CR   (0x00000002 | 0x00000004)
#define SQ_TRANSIENT    ((SW_SQ_DESTR)(INT_PTR)-1)

static int (WINAPI *p_sqlite3_open_v2)(const char *, sw_sqlite3 **, int, const char *);
static int (WINAPI *p_sqlite3_close_v2)(sw_sqlite3 *);
static int (WINAPI *p_sqlite3_exec)(sw_sqlite3 *, const char *, SW_SQ_EXEC_CB, void *, char **);
static void (WINAPI *p_sqlite3_free)(void *);
static int (WINAPI *p_sqlite3_prepare_v2)(sw_sqlite3 *, const char *, int, sw_sqlite3_stmt **, const char **);
static int (WINAPI *p_sqlite3_finalize)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_reset)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_clear_bindings)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_step)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_bind_int)(sw_sqlite3_stmt *, int, int);
static int (WINAPI *p_sqlite3_bind_int64)(sw_sqlite3_stmt *, int, int64_t);
static int (WINAPI *p_sqlite3_bind_double)(sw_sqlite3_stmt *, int, double);
static int (WINAPI *p_sqlite3_bind_text)(sw_sqlite3_stmt *, int, const char *, int, SW_SQ_DESTR);
static int (WINAPI *p_sqlite3_bind_blob)(sw_sqlite3_stmt *, int, const void *, int, SW_SQ_DESTR);
static int (WINAPI *p_sqlite3_bind_null)(sw_sqlite3_stmt *, int);
static int (WINAPI *p_sqlite3_bind_zeroblob)(sw_sqlite3_stmt *, int, int);
static int (WINAPI *p_sqlite3_bind_parameter_count)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_bind_parameter_index)(sw_sqlite3_stmt *, const char *);
static const char *(WINAPI *p_sqlite3_bind_parameter_name)(sw_sqlite3_stmt *, int);
static int (WINAPI *p_sqlite3_column_count)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_column_type)(sw_sqlite3_stmt *, int);
static int (WINAPI *p_sqlite3_column_int)(sw_sqlite3_stmt *, int);
static int64_t (WINAPI *p_sqlite3_column_int64)(sw_sqlite3_stmt *, int);
static double (WINAPI *p_sqlite3_column_double)(sw_sqlite3_stmt *, int);
static const unsigned char *(WINAPI *p_sqlite3_column_text)(sw_sqlite3_stmt *, int);
static const void *(WINAPI *p_sqlite3_column_blob)(sw_sqlite3_stmt *, int);
static int (WINAPI *p_sqlite3_column_bytes)(sw_sqlite3_stmt *, int);
static const char *(WINAPI *p_sqlite3_column_name)(sw_sqlite3_stmt *, int);
static int (WINAPI *p_sqlite3_changes)(sw_sqlite3 *);
static int64_t (WINAPI *p_sqlite3_last_insert_rowid)(sw_sqlite3 *);
static int (WINAPI *p_sqlite3_get_autocommit)(sw_sqlite3 *);
static int (WINAPI *p_sqlite3_errcode)(sw_sqlite3 *);
static int (WINAPI *p_sqlite3_extended_errcode)(sw_sqlite3 *);
static int (WINAPI *p_sqlite3_stmt_readonly)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_stmt_busy)(sw_sqlite3_stmt *);
static int (WINAPI *p_sqlite3_complete)(const char *);
static int (WINAPI *p_sqlite3_create_function_v2)(sw_sqlite3 *, const char *, int, int, void *, SW_SQ_FUNC, SW_SQ_FUNC, void (WINAPI *)(sw_sqlite3_context *), SW_SQ_DESTR);
static int (WINAPI *p_sqlite3_create_collation_v2)(sw_sqlite3 *, const char *, int, void *, SW_SQ_COLL, SW_SQ_DESTR);
static int64_t (WINAPI *p_sqlite3_value_int64)(sw_sqlite3_value *);
static void (WINAPI *p_sqlite3_result_int64)(sw_sqlite3_context *, int64_t);
static int (WINAPI *p_sqlite3_blob_open)(sw_sqlite3 *, const char *, const char *, const char *, int64_t, int, sw_sqlite3_blob **);
static int (WINAPI *p_sqlite3_blob_bytes)(sw_sqlite3_blob *);
static int (WINAPI *p_sqlite3_blob_read)(sw_sqlite3_blob *, void *, int, int);
static int (WINAPI *p_sqlite3_blob_write)(sw_sqlite3_blob *, const void *, int, int);
static int (WINAPI *p_sqlite3_blob_close)(sw_sqlite3_blob *);
static sw_sqlite3_backup *(WINAPI *p_sqlite3_backup_init)(sw_sqlite3 *, const char *, sw_sqlite3 *, const char *);
static int (WINAPI *p_sqlite3_backup_step)(sw_sqlite3_backup *, int);
static int (WINAPI *p_sqlite3_backup_remaining)(sw_sqlite3_backup *);
static int (WINAPI *p_sqlite3_backup_pagecount)(sw_sqlite3_backup *);
static int (WINAPI *p_sqlite3_backup_finish)(sw_sqlite3_backup *);

static void WINAPI s1_func_mix(sw_sqlite3_context *ctx, int argc, sw_sqlite3_value **argv)
{
    int64_t a = (argc >= 1) ? p_sqlite3_value_int64(argv[0]) : 0;
    int64_t b = (argc >= 2) ? p_sqlite3_value_int64(argv[1]) : 0;
    p_sqlite3_result_int64(ctx, a * 13 + b * 7 + 1);
}

static int WINAPI s1_coll_rev(void *arg, int n1, const void *p1, int n2, const void *p2)
{
    int mn = n1 < n2 ? n1 : n2;
    int cmp = memcmp(p1, p2, (size_t)mn);
    (void)arg;
    if (cmp == 0) cmp = n1 - n2;
    return -cmp;
}

static int WINAPI s1_exec_cb(void *arg, int ncol, char **vals, char **cols)
{
    uint32_t *h = (uint32_t *)arg;
    int i;
    (void)cols;
    for (i = 0; i < ncol; i++) {
        const char *s = vals[i] ? vals[i] : "<N>";
        *h = fnv_acc(*h, s, strlen(s));
    }
    return 0;
}

static struct {
    sw_sqlite3 *db[2];
    sw_sqlite3_stmt *ins;
    sw_sqlite3_stmt *sel;
    int sp_depth;
} S1;

static void s1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        int id = 1 + (int)(a % 24);
        int64_t iv = (int64_t)((int)(b % 2000) - 1000);
        double rv = ((double)(c % 200) - 100.0) / 8.0;
        char txt[24];
        BYTE blb[16];
        int rc, r1, r2, r3, r4;
        snprintf(txt, sizeof(txt), "row_%02u_%u", d % 20u, a % 7u);
        for (int i = 0; i < 16; i++) blb[i] = (BYTE)((a + b + (uint32_t)i * 19u) & 0xFFu);
        p_sqlite3_reset(S1.ins);
        p_sqlite3_clear_bindings(S1.ins);
        r1 = p_sqlite3_bind_int(S1.ins, 1, id);
        r2 = (d % 6 == 0) ? p_sqlite3_bind_null(S1.ins, 2) : p_sqlite3_bind_int64(S1.ins, 2, iv);
        r3 = p_sqlite3_bind_double(S1.ins, 3, rv);
        r4 = p_sqlite3_bind_text(S1.ins, 4, txt, -1, SQ_TRANSIENT);
        if (d % 5 == 0) p_sqlite3_bind_zeroblob(S1.ins, 5, 16);
        else p_sqlite3_bind_blob(S1.ins, 5, blb, 16, SQ_TRANSIENT);
        rc = p_sqlite3_step(S1.ins);
        p_sqlite3_reset(S1.ins);
        snprintf(v, vn, "ins:%d:b%d/%d/%d/%d,rc%d,ch%d,rid%lld",
                 id, r1, r2, r3, r4, rc, p_sqlite3_changes(S1.db[0]), (long long)p_sqlite3_last_insert_rowid(S1.db[0]));
        break;
    }
    case 1: {
        int id = 1 + (int)(a % 24);
        int rc, t1 = -1, t4 = -1, bb = 0;
        int64_t iv = 0;
        double rv = 0.0;
        char s1[32] = "-";
        uint32_t bh = 0;
        p_sqlite3_reset(S1.sel);
        p_sqlite3_bind_int(S1.sel, 1, id);
        rc = p_sqlite3_step(S1.sel);
        if (rc == SQ_ROW) {
            const unsigned char *tx = p_sqlite3_column_text(S1.sel, 3);
            const void *bp = p_sqlite3_column_blob(S1.sel, 4);
            t1 = p_sqlite3_column_type(S1.sel, 1);
            iv = p_sqlite3_column_int64(S1.sel, 1);
            rv = p_sqlite3_column_double(S1.sel, 2);
            if (tx) a2a((const char *)tx, 28, s1, sizeof(s1));
            t4 = p_sqlite3_column_type(S1.sel, 4);
            bb = p_sqlite3_column_bytes(S1.sel, 4);
            if (bp && bb > 0) bh = afnv(bp, (size_t)bb);
        }
        p_sqlite3_reset(S1.sel);
        snprintf(v, vn, "sel:%d:rc%d,t%d/%d,i%lld,d%d,'%s',b%d/%08lX",
                 id, rc, t1, t4, (long long)iv, (int)(rv * 8.0), s1, bb, H(bh));
        break;
    }
    case 2: {
        char sql[64];
        int rc;
        if ((a % 3) == 0 && S1.sp_depth < 4) {
            snprintf(sql, sizeof(sql), "SAVEPOINT sp%d;", S1.sp_depth);
            rc = p_sqlite3_exec(S1.db[0], sql, NULL, NULL, NULL);
            if (rc == SQ_OK) S1.sp_depth++;
            snprintf(v, vn, "tx_sp:push:rc%d,d%d,ac%d", rc, S1.sp_depth, p_sqlite3_get_autocommit(S1.db[0]));
        } else if ((a % 3) == 1 && S1.sp_depth > 0) {
            S1.sp_depth--;
            snprintf(sql, sizeof(sql), "RELEASE SAVEPOINT sp%d;", S1.sp_depth);
            rc = p_sqlite3_exec(S1.db[0], sql, NULL, NULL, NULL);
            snprintf(v, vn, "tx_sp:rel:rc%d,d%d,ac%d", rc, S1.sp_depth, p_sqlite3_get_autocommit(S1.db[0]));
        } else if (S1.sp_depth > 0) {
            snprintf(sql, sizeof(sql), "ROLLBACK TO SAVEPOINT sp%d;", S1.sp_depth - 1);
            rc = p_sqlite3_exec(S1.db[0], sql, NULL, NULL, NULL);
            snprintf(v, vn, "tx_sp:rb:rc%d,d%d,ac%d", rc, S1.sp_depth, p_sqlite3_get_autocommit(S1.db[0]));
        } else {
            rc = p_sqlite3_exec(S1.db[0], "ROLLBACK;", NULL, NULL, NULL);
            snprintf(v, vn, "tx_sp:rb0:rc%d,ec%d", rc, p_sqlite3_errcode(S1.db[0]));
        }
        break;
    }
    case 3: {
        sw_sqlite3_stmt *st = NULL;
        int rc, pc = -1, pi = -1, ro = -1, bsy = -1, cc = -1;
        const char *pn = NULL, *cn = NULL;
        char s1[24] = "-", s2[24] = "-";
        rc = p_sqlite3_prepare_v2(S1.db[0], "SELECT id, my_mix(id, :k) AS mx FROM items WHERE id <= :m ORDER BY txt COLLATE my_rev LIMIT 5;", -1, &st, NULL);
        if (rc == SQ_OK && st) {
            uint32_t h = 2166136261u;
            int rows = 0;
            pc = p_sqlite3_bind_parameter_count(st);
            pi = p_sqlite3_bind_parameter_index(st, ":m");
            pn = p_sqlite3_bind_parameter_name(st, 1);
            cn = p_sqlite3_column_name(st, 1);
            ro = p_sqlite3_stmt_readonly(st);
            cc = p_sqlite3_column_count(st);
            if (pn) a2a(pn, 20, s1, sizeof(s1));
            if (cn) a2a(cn, 20, s2, sizeof(s2));
            p_sqlite3_bind_int(st, 1, (int)(a % 10));
            p_sqlite3_bind_int(st, 2, (int)(5 + (b % 20)));
            while (p_sqlite3_step(st) == SQ_ROW) {
                int64_t x = p_sqlite3_column_int64(st, 1);
                if (rows == 0) bsy = p_sqlite3_stmt_busy(st);
                h = fnv_acc(h, &x, sizeof(x));
                rows++;
            }
            p_sqlite3_finalize(st);
            snprintf(v, vn, "fn_col:pc%d,pi%d,'%s','%s',ro%d,cc%d,b%d,r%d,h%08lX",
                     pc, pi, s1, s2, ro, cc, bsy, rows, H(h));
        } else {
            snprintf(v, vn, "fn_col:err%d", rc);
        }
        break;
    }
    case 4: {
        int id = 1 + (int)(a % 24);
        sw_sqlite3_blob *bl = NULL;
        int rc = p_sqlite3_blob_open(S1.db[0], "main", "items", "raw", id, (b & 1) ? 1 : 0, &bl);
        if (rc == SQ_OK && bl) {
            int sz = p_sqlite3_blob_bytes(bl);
            BYTE rd[8], wr[4];
            int rrd, rwr = -1;
            memset(rd, 0, sizeof(rd));
            rrd = p_sqlite3_blob_read(bl, rd, (sz >= 8) ? 8 : sz, 0);
            if (b & 1) {
                wr[0] = (BYTE)(c & 0xFF); wr[1] = (BYTE)(d & 0xFF); wr[2] = 0x5Au; wr[3] = 0xA5u;
                rwr = p_sqlite3_blob_write(bl, wr, 4, (c % 2 == 0 && sz >= 8) ? 4 : 99);
            }
            p_sqlite3_blob_close(bl);
            snprintf(v, vn, "blob:%d,w%u:sz%d,rd%d,wr%d,h%08lX", id, b & 1u, sz, rrd, rwr, H(afnv(rd, sizeof(rd))));
        } else {
            snprintf(v, vn, "blob:%d,w%u:rc%d,ec%d", id, b & 1u, rc, p_sqlite3_extended_errcode(S1.db[0]));
        }
        break;
    }
    case 5: {
        sw_sqlite3_backup *bk = p_sqlite3_backup_init(S1.db[1], "main", S1.db[0], "main");
        if (bk) {
            int rs = p_sqlite3_backup_step(bk, (a & 1) ? -1 : 2);
            int rem = p_sqlite3_backup_remaining(bk);
            int pc = p_sqlite3_backup_pagecount(bk);
            int rf = p_sqlite3_backup_finish(bk);
            uint32_t h = 2166136261u;
            int re = p_sqlite3_exec(S1.db[1], "SELECT count(*), coalesce(sum(id),0) FROM items;", s1_exec_cb, &h, NULL);
            snprintf(v, vn, "bkp:s%d,rem%d,pc%d,f%d,q%d,h%08lX", rs, rem, pc > 0 ? 1 : 0, rf, re, H(h));
        } else {
            snprintf(v, vn, "bkp:null:%d", p_sqlite3_errcode(S1.db[1]));
        }
        break;
    }
    case 6: {
        static const char *const bad_sqls[5] = {
            "SELECT * FROM nonexistent_tbl;",
            "INSERT INTO items(id, iv, rv, txt, raw) VALUES(1, 1, 1.0, 'dup', X'00');",
            "SYNTAX ERROR HERE;;;",
            "UPDATE items SET id = NULL WHERE id = 1;",
            "PRAGMA user_version = 42; PRAGMA user_version;"
        };
        uint32_t h = 2166136261u;
        char *errmsg = NULL;
        int rc = p_sqlite3_exec(S1.db[0], bad_sqls[a % 5], s1_exec_cb, &h, &errmsg);
        int has_msg = errmsg != NULL ? 1 : 0;
        if (errmsg) p_sqlite3_free(errmsg);
        snprintf(v, vn, "errsql:%u:rc%d,ec%d,ex%d,m%d,h%08lX",
                 a % 5u, rc, p_sqlite3_errcode(S1.db[0]), p_sqlite3_extended_errcode(S1.db[0]), has_msg, H(h));
        break;
    }
    case 7: {
        static const char *const prags[4] = {
            "PRAGMA integrity_check;",
            "PRAGMA encoding;",
            "PRAGMA foreign_keys;",
            "PRAGMA table_info(items);"
        };
        uint32_t h = 2166136261u;
        int rc = p_sqlite3_exec(S1.db[0], prags[a % 4], s1_exec_cb, &h, NULL);
        int c1 = p_sqlite3_complete("SELECT 1;");
        int c2 = p_sqlite3_complete("SELECT 1");
        snprintf(v, vn, "prag:%u:rc%d,h%08lX,cmp%d/%d", a % 4u, rc, H(h), c1, c2);
        break;
    }
    case 8: {
        char sql[96];
        uint32_t h = 2166136261u;
        int rc;
        if (a & 1) {
            snprintf(sql, sizeof(sql), "DELETE FROM items WHERE id = %u;", 1u + (b % 24u));
            rc = p_sqlite3_exec(S1.db[0], sql, NULL, NULL, NULL);
            snprintf(v, vn, "del:%u:rc%d,ch%d", 1u + (b % 24u), rc, p_sqlite3_changes(S1.db[0]));
        } else {
            rc = p_sqlite3_exec(S1.db[0], "SELECT count(*), min(id), max(id) FROM items;", s1_exec_cb, &h, NULL);
            snprintf(v, vn, "agg:rc%d,h%08lX", rc, H(h));
        }
        break;
    }
    }
}

static void fuzz_winsqlite3_db(void)
{
    const uint64_t seed = 0x960153514C330001ULL;
    HMODULE m = LoadLibraryA("winsqlite3.dll");
    int ok = 0;
    memset(&S1, 0, sizeof(S1));
    LOAD(m, sqlite3_open_v2); LOAD(m, sqlite3_close_v2); LOAD(m, sqlite3_exec); LOAD(m, sqlite3_free);
    LOAD(m, sqlite3_prepare_v2); LOAD(m, sqlite3_finalize); LOAD(m, sqlite3_reset); LOAD(m, sqlite3_clear_bindings);
    LOAD(m, sqlite3_step); LOAD(m, sqlite3_bind_int); LOAD(m, sqlite3_bind_int64); LOAD(m, sqlite3_bind_double);
    LOAD(m, sqlite3_bind_text); LOAD(m, sqlite3_bind_blob); LOAD(m, sqlite3_bind_null); LOAD(m, sqlite3_bind_zeroblob);
    LOAD(m, sqlite3_bind_parameter_count); LOAD(m, sqlite3_bind_parameter_index); LOAD(m, sqlite3_bind_parameter_name);
    LOAD(m, sqlite3_column_count); LOAD(m, sqlite3_column_type); LOAD(m, sqlite3_column_int); LOAD(m, sqlite3_column_int64);
    LOAD(m, sqlite3_column_double); LOAD(m, sqlite3_column_text); LOAD(m, sqlite3_column_blob); LOAD(m, sqlite3_column_bytes);
    LOAD(m, sqlite3_column_name); LOAD(m, sqlite3_changes); LOAD(m, sqlite3_last_insert_rowid); LOAD(m, sqlite3_get_autocommit);
    LOAD(m, sqlite3_errcode); LOAD(m, sqlite3_extended_errcode); LOAD(m, sqlite3_stmt_readonly); LOAD(m, sqlite3_stmt_busy);
    LOAD(m, sqlite3_complete); LOAD(m, sqlite3_create_function_v2); LOAD(m, sqlite3_create_collation_v2);
    LOAD(m, sqlite3_value_int64); LOAD(m, sqlite3_result_int64);
    LOAD(m, sqlite3_blob_open); LOAD(m, sqlite3_blob_bytes); LOAD(m, sqlite3_blob_read); LOAD(m, sqlite3_blob_write); LOAD(m, sqlite3_blob_close);
    LOAD(m, sqlite3_backup_init); LOAD(m, sqlite3_backup_step); LOAD(m, sqlite3_backup_remaining); LOAD(m, sqlite3_backup_pagecount); LOAD(m, sqlite3_backup_finish);
    if (m && p_sqlite3_open_v2 && p_sqlite3_close_v2 && p_sqlite3_exec && p_sqlite3_prepare_v2 &&
        p_sqlite3_finalize && p_sqlite3_reset && p_sqlite3_clear_bindings && p_sqlite3_step &&
        p_sqlite3_bind_int && p_sqlite3_bind_int64 && p_sqlite3_bind_double && p_sqlite3_bind_text &&
        p_sqlite3_bind_blob && p_sqlite3_bind_null && p_sqlite3_bind_zeroblob &&
        p_sqlite3_bind_parameter_count && p_sqlite3_bind_parameter_index && p_sqlite3_bind_parameter_name &&
        p_sqlite3_column_count && p_sqlite3_column_type && p_sqlite3_column_int && p_sqlite3_column_int64 &&
        p_sqlite3_column_double && p_sqlite3_column_text && p_sqlite3_column_blob && p_sqlite3_column_bytes &&
        p_sqlite3_column_name && p_sqlite3_changes && p_sqlite3_last_insert_rowid && p_sqlite3_get_autocommit &&
        p_sqlite3_errcode && p_sqlite3_extended_errcode && p_sqlite3_stmt_readonly && p_sqlite3_stmt_busy &&
        p_sqlite3_complete && p_sqlite3_create_function_v2 && p_sqlite3_create_collation_v2 &&
        p_sqlite3_value_int64 && p_sqlite3_result_int64 && p_sqlite3_blob_open && p_sqlite3_blob_bytes &&
        p_sqlite3_blob_read && p_sqlite3_blob_write && p_sqlite3_blob_close &&
        p_sqlite3_backup_init && p_sqlite3_backup_step && p_sqlite3_backup_remaining &&
        p_sqlite3_backup_pagecount && p_sqlite3_backup_finish) {
        if (p_sqlite3_open_v2(":memory:", &S1.db[0], SQ_OPEN_RW_CR, NULL) == SQ_OK &&
            p_sqlite3_open_v2(":memory:", &S1.db[1], SQ_OPEN_RW_CR, NULL) == SQ_OK) {
            p_sqlite3_exec(S1.db[0],
                "CREATE TABLE items(id INTEGER PRIMARY KEY NOT NULL, iv INTEGER, rv REAL, txt TEXT, raw BLOB);"
                "INSERT INTO items VALUES(1, 100, 1.5, 'init1', X'0102030405060708090A0B0C0D0E0F10');",
                NULL, NULL, NULL);
            p_sqlite3_create_function_v2(S1.db[0], "my_mix", 2, SQ_UTF8 | SQ_DETERMINISTIC, NULL, s1_func_mix, NULL, NULL, NULL);
            p_sqlite3_create_collation_v2(S1.db[0], "my_rev", SQ_UTF8, NULL, s1_coll_rev, NULL);
            if (p_sqlite3_prepare_v2(S1.db[0], "INSERT OR REPLACE INTO items(id,iv,rv,txt,raw) VALUES(?,?,?,?,?);", -1, &S1.ins, NULL) == SQ_OK &&
                p_sqlite3_prepare_v2(S1.db[0], "SELECT id,iv,rv,txt,raw FROM items WHERE id=?;", -1, &S1.sel, NULL) == SQ_OK) {
                ok = 1;
            }
        }
    }
    run_domain("winsqlite3_db", seed, 9, ok, m ? "noapi" : "nodll", s1_step);
    if (S1.ins && p_sqlite3_finalize) p_sqlite3_finalize(S1.ins);
    if (S1.sel && p_sqlite3_finalize) p_sqlite3_finalize(S1.sel);
    if (S1.db[0] && p_sqlite3_close_v2) p_sqlite3_close_v2(S1.db[0]);
    if (S1.db[1] && p_sqlite3_close_v2) p_sqlite3_close_v2(S1.db[1]);
}

/* =========================================================================
 * 2. fuzz.msasn1_wintrust: msasn1.dll (BER/DER PDU round-trips & options),
 *    cryptxml.dll (algorithm lookup + offline HMAC-SHA256 XMLDSig round-trip),
 *    wintrust.dll (offline WinVerifyTrust + CryptCATAdmin* + CryptCATOpen).
 * ========================================================================= */
#pragma pack(push, 8)
typedef struct SW_ASN1encoding_s *SW_ASN1enc;
typedef struct SW_ASN1decoding_s *SW_ASN1dec;
typedef struct SW_ASN1module_s *SW_ASN1mod;
typedef int32_t (WINAPI *SW_ASN1BerEncFn)(SW_ASN1enc, uint32_t, void *);
typedef int32_t (WINAPI *SW_ASN1BerDecFn)(SW_ASN1dec, uint32_t, void *);
typedef void (WINAPI *SW_ASN1FreeFn)(void *);
typedef void (WINAPI *SW_ASN1GenFn)(void);

typedef struct {
    uint32_t length;
    uint8_t *value;
} SW_ASN1oct;

typedef struct {
    uint16_t count;
    uint32_t value[16];
} SW_ASN1oid2;

struct SW_ASN1encoding_s {
    uint32_t magic;
    uint32_t version;
    SW_ASN1mod module;
    uint8_t *buf;
    uint32_t size;
    uint32_t len;
    int32_t err;
    uint32_t bit;
    uint8_t *pos;
    uint32_t cbExtraHeader;
    uint32_t eRule;
    uint32_t dwFlags;
};

struct SW_ASN1decoding_s {
    uint32_t magic;
    uint32_t version;
    SW_ASN1mod module;
    uint8_t *buf;
    uint32_t size;
    uint32_t len;
    int32_t err;
    uint32_t bit;
    uint8_t *pos;
    uint32_t eRule;
    uint32_t dwFlags;
};

typedef struct {
    uint32_t eOption;
    union {
        uint32_t eRule;
        uint32_t cbRequiredDecodedBufSize;
        struct { uint8_t *pbBuf; uint32_t cbBufSize; } Buffer;
    } u;
} SW_ASN1opt;
#pragma pack(pop)

typedef struct {
    uint8_t b;
    int32_t s;
    uint32_t u;
    SW_ASN1oct oct;
    SW_ASN1oid2 oid;
} SW_PDU0;

static SW_ASN1mod (WINAPI *p_ASN1_CreateModule)(uint32_t, uint32_t, uint32_t, uint32_t, const SW_ASN1GenFn *, const SW_ASN1GenFn *, const SW_ASN1FreeFn *, const uint32_t *, uint32_t);
static void (WINAPI *p_ASN1_CloseModule)(SW_ASN1mod);
static int32_t (WINAPI *p_ASN1_CreateEncoder)(SW_ASN1mod, SW_ASN1enc *, uint8_t *, uint32_t, SW_ASN1enc);
static void (WINAPI *p_ASN1_CloseEncoder)(SW_ASN1enc);
static void (WINAPI *p_ASN1_FreeEncoded)(SW_ASN1enc, void *);
static int32_t (WINAPI *p_ASN1_Encode)(SW_ASN1enc, void *, uint32_t, uint32_t, uint8_t *, uint32_t);
static int32_t (WINAPI *p_ASN1_CreateDecoder)(SW_ASN1mod, SW_ASN1dec *, uint8_t *, uint32_t, SW_ASN1dec);
static void (WINAPI *p_ASN1_CloseDecoder)(SW_ASN1dec);
static void (WINAPI *p_ASN1_FreeDecoded)(SW_ASN1dec, void *, uint32_t);
static int32_t (WINAPI *p_ASN1_Decode)(SW_ASN1dec, void **, uint32_t, uint32_t, uint8_t *, uint32_t);
static int32_t (WINAPI *p_ASN1_SetEncoderOption)(SW_ASN1enc, SW_ASN1opt *);
static int32_t (WINAPI *p_ASN1_GetEncoderOption)(SW_ASN1enc, SW_ASN1opt *);
static int (WINAPI *p_ASN1BEREncExplicitTag)(SW_ASN1enc, uint32_t, uint32_t *);
static int (WINAPI *p_ASN1BEREncEndOfContents)(SW_ASN1enc, uint32_t);
static int (WINAPI *p_ASN1BEREncBool)(SW_ASN1enc, uint32_t, uint8_t);
static int (WINAPI *p_ASN1BEREncS32)(SW_ASN1enc, uint32_t, int32_t);
static int (WINAPI *p_ASN1BEREncU32)(SW_ASN1enc, uint32_t, uint32_t);
static int (WINAPI *p_ASN1BEREncOctetString)(SW_ASN1enc, uint32_t, uint32_t, uint8_t *);
static int (WINAPI *p_ASN1BEREncObjectIdentifier2)(SW_ASN1enc, uint32_t, SW_ASN1oid2 *);
static int (WINAPI *p_ASN1BERDecExplicitTag)(SW_ASN1dec, uint32_t, SW_ASN1dec *, uint8_t **);
static int (WINAPI *p_ASN1BERDecEndOfContents)(SW_ASN1dec, SW_ASN1dec, uint8_t *);
static int (WINAPI *p_ASN1BERDecBool)(SW_ASN1dec, uint32_t, uint8_t *);
static int (WINAPI *p_ASN1BERDecS32Val)(SW_ASN1dec, uint32_t, int32_t *);
static int (WINAPI *p_ASN1BERDecU32Val)(SW_ASN1dec, uint32_t, uint32_t *);
static int (WINAPI *p_ASN1BERDecOctetString)(SW_ASN1dec, uint32_t, SW_ASN1oct *);
static int (WINAPI *p_ASN1BERDecObjectIdentifier2)(SW_ASN1dec, uint32_t, SW_ASN1oid2 *);

static int32_t WINAPI a2_enc_pdu0(SW_ASN1enc enc, uint32_t tag, void *data)
{
    SW_PDU0 *p = (SW_PDU0 *)data;
    uint32_t lo = 0;
    if (!p_ASN1BEREncExplicitTag(enc, tag ? tag : 0x10u, &lo)) return 0;
    if (!p_ASN1BEREncBool(enc, 0x01u, p->b)) return 0;
    if (!p_ASN1BEREncS32(enc, 0x02u, p->s)) return 0;
    if (!p_ASN1BEREncU32(enc, 0x02u, p->u)) return 0;
    if (!p_ASN1BEREncOctetString(enc, 0x04u, p->oct.length, p->oct.value)) return 0;
    if (!p_ASN1BEREncObjectIdentifier2(enc, 0x06u, &p->oid)) return 0;
    return p_ASN1BEREncEndOfContents(enc, lo);
}

static int32_t WINAPI a2_dec_pdu0(SW_ASN1dec dec, uint32_t tag, void *data)
{
    SW_PDU0 *p = (SW_PDU0 *)data;
    SW_ASN1dec sub = NULL;
    uint8_t *end = NULL;
    if (!p_ASN1BERDecExplicitTag(dec, tag ? tag : 0x10u, &sub, &end)) return 0;
    if (!p_ASN1BERDecBool(sub, 0x01u, &p->b)) return 0;
    if (!p_ASN1BERDecS32Val(sub, 0x02u, &p->s)) return 0;
    if (!p_ASN1BERDecU32Val(sub, 0x02u, &p->u)) return 0;
    if (!p_ASN1BERDecOctetString(sub, 0x04u, &p->oct)) return 0;
    if (!p_ASN1BERDecObjectIdentifier2(sub, 0x06u, &p->oid)) return 0;
    return p_ASN1BERDecEndOfContents(dec, sub, end);
}

static void WINAPI a2_free_pdu0(void *data)
{
    (void)data;
}

/* Minimal CryptXML ABI structs (Windows SDK cryptxml.h) */
typedef void *SW_HCRYPTXML;
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } SW_CXML_BLOB;
typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; SW_CXML_BLOB Encoded; } SW_CXML_ALG;
typedef struct { ULONG cbSize; DWORD dwErrorStatus; DWORD dwInfoStatus; } SW_CXML_STATUS;
typedef struct {
    DWORD cbSize;
    const WCHAR *wszAlgorithmURI;
    const WCHAR *wszName;
    DWORD dwGroupId;
    const WCHAR *wszCNGAlgid;
    const WCHAR *wszCNGExtraAlgid;
    DWORD dwSignFlags;
    DWORD dwVerifyFlags;
    void *pvPaddingInfo;
    void *pvExtraInfo;
} SW_CXML_ALG_INFO;
typedef HRESULT (WINAPI *SW_CXML_WRITE_CB)(void *, const BYTE *, ULONG);

static const SW_CXML_ALG_INFO *(WINAPI *p_CryptXmlFindAlgorithmInfo)(DWORD, const void *, DWORD, DWORD);
static HRESULT (WINAPI *p_CryptXmlOpenToEncode)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, SW_HCRYPTXML *);
static HRESULT (WINAPI *p_CryptXmlOpenToDecode)(const void *, DWORD, const void *, ULONG, const SW_CXML_BLOB *, SW_HCRYPTXML *);
static HRESULT (WINAPI *p_CryptXmlAddObject)(SW_HCRYPTXML, DWORD, const void *, ULONG, const SW_CXML_BLOB *, const void **);
static HRESULT (WINAPI *p_CryptXmlCreateReference)(SW_HCRYPTXML, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const SW_CXML_ALG *, ULONG, const SW_CXML_ALG *, SW_HCRYPTXML *);
static HRESULT (WINAPI *p_CryptXmlSetHMACSecret)(SW_HCRYPTXML, const BYTE *, ULONG);
static HRESULT (WINAPI *p_CryptXmlSign)(SW_HCRYPTXML, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const SW_CXML_ALG *, const SW_CXML_ALG *);
static HRESULT (WINAPI *p_CryptXmlEncode)(SW_HCRYPTXML, DWORD, const void *, ULONG, void *, SW_CXML_WRITE_CB);
static HRESULT (WINAPI *p_CryptXmlGetStatus)(SW_HCRYPTXML, SW_CXML_STATUS *);
static HRESULT (WINAPI *p_CryptXmlClose)(SW_HCRYPTXML);

typedef struct { BYTE buf[4096]; ULONG len; } A2_XBUF;
static HRESULT WINAPI a2_cxml_write(void *st, const BYTE *pb, ULONG cb)
{
    A2_XBUF *xb = (A2_XBUF *)st;
    if (xb->len + cb > sizeof(xb->buf)) return E_OUTOFMEMORY;
    memcpy(xb->buf + xb->len, pb, cb);
    xb->len += cb;
    return S_OK;
}

static LONG (WINAPI *p_WinVerifyTrust)(HWND, GUID *, LPVOID);
static BOOL (WINAPI *p_CryptCATAdminAcquireContext2)(HCATADMIN *, const GUID *, PCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
static BOOL (WINAPI *p_CryptCATAdminReleaseContext)(HCATADMIN, DWORD);
static BOOL (WINAPI *p_CryptCATAdminCalcHashFromFileHandle2)(HCATADMIN, HANDLE, DWORD *, BYTE *, DWORD);
static HANDLE (WINAPI *p_CryptCATOpen)(LPWSTR, DWORD, HCRYPTPROV, DWORD, DWORD);
static BOOL (WINAPI *p_CryptCATClose)(HANDLE);

static struct {
    SW_ASN1mod mod;
    SW_ASN1enc enc;
    SW_ASN1dec dec;
    int has_asn1;
    int has_cxml;
    int has_wt;
    WCHAR sample_path[MAX_PATH];
} A2;

static void a2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        SW_PDU0 in_p;
        BYTE oct_buf[12];
        int32_t er, dr = -999;
        void *out_p = NULL;
        if (!A2.has_asn1) { snprintf(v, vn, "asn_rt:no"); break; }
        memset(&in_p, 0, sizeof(in_p));
        in_p.b = (uint8_t)(a & 1u);
        in_p.s = (int32_t)((int)(b % 4001) - 2000);
        in_p.u = (c << 8) ^ d;
        in_p.oct.length = 1u + (a % 10u);
        for (uint32_t i = 0; i < in_p.oct.length; i++) oct_buf[i] = (uint8_t)((b + i * 23u) & 0xFFu);
        in_p.oct.value = oct_buf;
        in_p.oid.count = 4;
        in_p.oid.value[0] = 1; in_p.oid.value[1] = 2; in_p.oid.value[2] = 840; in_p.oid.value[3] = 100u + (d % 500u);
        er = p_ASN1_Encode(A2.enc, &in_p, 0, 0x10u /* ALLOCATEBUFFER */, NULL, 0);
        if (er == 0 && A2.enc->buf && A2.enc->len > 0) {
            uint32_t eh = afnv(A2.enc->buf, A2.enc->len);
            uint32_t elen = A2.enc->len;
            dr = p_ASN1_Decode(A2.dec, &out_p, 0, 0x08u /* SETBUFFER */, A2.enc->buf, elen);
            if (dr == 0 && out_p) {
                SW_PDU0 *q = (SW_PDU0 *)out_p;
                int eq = (q->b == in_p.b && q->s == in_p.s && q->u == in_p.u &&
                          q->oct.length == in_p.oct.length &&
                          memcmp(q->oct.value, in_p.oct.value, in_p.oct.length) == 0 &&
                          q->oid.count == in_p.oid.count &&
                          q->oid.value[3] == in_p.oid.value[3]);
                p_ASN1_FreeDecoded(A2.dec, out_p, 0);
                p_ASN1_FreeEncoded(A2.enc, A2.enc->buf);
                snprintf(v, vn, "asn_rt:er0,l%lu,h%08lX,dr0,eq%d", H(elen), H(eh), eq);
            } else {
                p_ASN1_FreeEncoded(A2.enc, A2.enc->buf);
                snprintf(v, vn, "asn_rt:er0,l%lu,h%08lX,dr%ld", H(elen), H(eh), (long)dr);
            }
        } else {
            snprintf(v, vn, "asn_rt:er%ld", (long)er);
        }
        break;
    }
    case 1: {
        SW_ASN1opt opt;
        int32_t r1, r2, r3;
        static const uint32_t rules[3] = { 0x0100u, 0x0200u, 0x0400u };
        if (!A2.has_asn1) { snprintf(v, vn, "asn_opt:no"); break; }
        memset(&opt, 0, sizeof(opt));
        opt.eOption = 0x101u /* CHANGE_RULE */;
        opt.u.eRule = rules[a % 3];
        r1 = p_ASN1_SetEncoderOption(A2.enc, &opt);
        memset(&opt, 0, sizeof(opt));
        opt.eOption = 0x201u /* GET_RULE */;
        r2 = p_ASN1_GetEncoderOption(A2.enc, &opt);
        {
            /* Bad PDU decode / truncated DER error paths */
            uint8_t bad[6] = { 0x30, 0x20, 0x01, 0x01, 0xFF, 0x02 };
            void *out_p = NULL;
            uint32_t pdu = (b & 1) ? 0u : 99u;
            r3 = p_ASN1_Decode(A2.dec, &out_p, pdu, 0x08u, bad, (b & 2) ? 6u : 2u);
            if (out_p) p_ASN1_FreeDecoded(A2.dec, out_p, pdu);
        }
        snprintf(v, vn, "asn_opt:r%ld/%ld,rl%lX,bad%ld", (long)r1, (long)r2, H(opt.u.eRule), (long)r3);
        break;
    }
    case 2: {
        static const WCHAR *const uris[5] = {
            L"http://www.w3.org/2001/04/xmlenc#sha256",
            L"http://www.w3.org/2000/09/xmldsig#sha1",
            L"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
            L"http://invalid.example/unknown-alg"
        };
        const SW_CXML_ALG_INFO *ai;
        char nm[32] = "-", cng[32] = "-";
        if (!A2.has_cxml) { snprintf(v, vn, "cxml_alg:no"); break; }
        ai = p_CryptXmlFindAlgorithmInfo(1u /* URI */, uris[a % 5], 0, 0);
        if (ai) {
            w2a(ai->wszName, 28, nm, sizeof(nm));
            w2a(ai->wszCNGAlgid, 28, cng, sizeof(cng));
            snprintf(v, vn, "cxml_alg:%u:ok,g%lu,'%s','%s'", a % 5u, H(ai->dwGroupId), nm, cng);
        } else {
            snprintf(v, vn, "cxml_alg:%u:null", a % 5u);
        }
        break;
    }
    case 3: {
        SW_HCRYPTXML hsig = NULL, href = NULL, hdec = NULL;
        SW_CXML_ALG dig, c14n, sm;
        SW_CXML_BLOB objb, decb;
        SW_CXML_STATUS st;
        A2_XBUF xb;
        static const char obj_xml[] = "<Object Id=\"obj1\" xmlns=\"http://www.w3.org/2000/09/xmldsig#\">payload42</Object>";
        static const BYTE secret[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        HRESULT h1, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL, h5 = E_FAIL, h6 = E_FAIL, h7 = E_FAIL;
        if (!A2.has_cxml) { snprintf(v, vn, "cxml_sig:no"); break; }
        memset(&dig, 0, sizeof(dig)); dig.cbSize = sizeof(dig);
        dig.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
        memset(&c14n, 0, sizeof(c14n)); c14n.cbSize = sizeof(c14n);
        c14n.wszAlgorithm = L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
        memset(&sm, 0, sizeof(sm)); sm.cbSize = sizeof(sm);
        sm.wszAlgorithm = L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
        objb.dwCharset = 1; objb.cbData = (ULONG)(sizeof(obj_xml) - 1); objb.pbData = (BYTE *)obj_xml;
        memset(&xb, 0, sizeof(xb));
        memset(&st, 0, sizeof(st)); st.cbSize = sizeof(st);
        h1 = p_CryptXmlOpenToEncode(NULL, 0, L"sig1", NULL, 0, NULL, &hsig);
        if (SUCCEEDED(h1) && hsig) {
            h2 = p_CryptXmlAddObject(hsig, 0, NULL, 0, &objb, NULL);
            h3 = p_CryptXmlCreateReference(hsig, 0, L"ref1", L"#obj1", NULL, &dig, 0, NULL, &href);
            h4 = p_CryptXmlSetHMACSecret(hsig, secret, sizeof(secret));
            h5 = p_CryptXmlSign(hsig, 0, 0, 0, 0, NULL, &sm, &c14n);
            if (SUCCEEDED(h5)) h6 = p_CryptXmlEncode(hsig, 1 /* UTF8 */, NULL, 0, &xb, a2_cxml_write);
            p_CryptXmlClose(hsig);
        }
        if (SUCCEEDED(h6) && xb.len > 0) {
            decb.dwCharset = 1; decb.cbData = xb.len; decb.pbData = xb.buf;
            h7 = p_CryptXmlOpenToDecode(NULL, 0, NULL, 0, &decb, &hdec);
            if (SUCCEEDED(h7) && hdec) {
                p_CryptXmlGetStatus(hdec, &st);
                p_CryptXmlClose(hdec);
            }
        }
        snprintf(v, vn, "cxml_sig:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,l%lu,d%08lX,st%lX/%lX",
                 H(h1), H(h2), H(h3), H(h4), H(h5), H(h6), H(xb.len), H(h7), H(st.dwErrorStatus), H(st.dwInfoStatus));
        break;
    }
    case 4: {
        GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        GUID bad_act = { 0x9602BAD1u, 0x1111u, 0x2222u, { 1,2,3,4,5,6,7,8 } };
        WINTRUST_FILE_INFO fi;
        WINTRUST_DATA wd;
        LONG r;
        int mode = (int)(a % 4);
        if (!A2.has_wt) { snprintf(v, vn, "wvt:no"); break; }
        memset(&fi, 0, sizeof(fi));
        fi.cbStruct = sizeof(fi);
        fi.pcwszFilePath = (mode == 1) ? L"C:\\sw96_nonexistent_file_9999.bin" : A2.sample_path;
        memset(&wd, 0, sizeof(wd));
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
        wd.dwStateAction = WTD_STATEACTION_VERIFY;
        wd.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
        if (mode == 3) {
            r = p_WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, NULL);
        } else {
            r = p_WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, (mode == 2) ? &bad_act : &act, &wd);
            wd.dwStateAction = WTD_STATEACTION_CLOSE;
            p_WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, (mode == 2) ? &bad_act : &act, &wd);
        }
        snprintf(v, vn, "wvt:m%d:r%08lX", mode, H(r));
        break;
    }
    case 5: {
        static const WCHAR *const algs[3] = { L"SHA256", L"SHA1", L"BADALG_XYZ" };
        HCATADMIN hca = NULL;
        BOOL ok1, ok2 = FALSE;
        BYTE hash[64];
        DWORD hlen = sizeof(hash);
        if (!A2.has_wt) { snprintf(v, vn, "cat_h:no"); break; }
        SetLastError(0);
        ok1 = p_CryptCATAdminAcquireContext2(&hca, NULL, algs[a % 3], NULL, 0);
        if (ok1 && hca) {
            HANDLE fh = CreateFileW(A2.sample_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                memset(hash, 0, sizeof(hash));
                ok2 = p_CryptCATAdminCalcHashFromFileHandle2(hca, fh, &hlen, hash, 0);
                CloseHandle(fh);
            }
            p_CryptCATAdminReleaseContext(hca, 0);
            snprintf(v, vn, "cat_h:%u:ok1,h%d,l%lu,%08lX", a % 3u, (int)ok2, H(hlen),
                     H(ok2 ? afnv(hash, hlen <= sizeof(hash) ? hlen : sizeof(hash)) : 0));
        } else {
            snprintf(v, vn, "cat_h:%u:err%lu", a % 3u, H(GetLastError()));
        }
        break;
    }
    case 6: {
        HANDLE hcat;
        WCHAR p[MAX_PATH];
        if (!A2.has_wt || !p_CryptCATOpen || !p_CryptCATClose) { snprintf(v, vn, "cat_o:no"); break; }
        if (a & 1) wcscpy(p, L"C:\\sw96_missing_cat_999.cat");
        else wcscpy(p, A2.sample_path);
        SetLastError(0);
        hcat = p_CryptCATOpen(p, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
        if (hcat != INVALID_HANDLE_VALUE && hcat != NULL) {
            BOOL cl = p_CryptCATClose(hcat);
            snprintf(v, vn, "cat_o:%u:ok,cl%d", a & 1u, (int)cl);
        } else {
            snprintf(v, vn, "cat_o:%u:inv,e%lu", a & 1u, H(GetLastError()));
        }
        break;
    }
    }
}

static void fuzz_msasn1_wintrust(void)
{
    const uint64_t seed = 0x960241534E310002ULL;
    HMODULE ma = LoadLibraryA("msasn1.dll");
    HMODULE mx = LoadLibraryA("cryptxml.dll");
    HMODULE mw = LoadLibraryA("wintrust.dll");
    BYTE sample[256];
    int ok = 0;
    memset(&A2, 0, sizeof(A2));
    for (int i = 0; i < 256; i++) sample[i] = (BYTE)((i * 37 + 13) & 0xFF);
    tmp_path(A2.sample_path, MAX_PATH, L"sw96_sample.bin");
    if (A2.sample_path[0]) write_temp_file(A2.sample_path, sample, sizeof(sample));

    LOAD(ma, ASN1_CreateModule); LOAD(ma, ASN1_CloseModule);
    LOAD(ma, ASN1_CreateEncoder); LOAD(ma, ASN1_CloseEncoder); LOAD(ma, ASN1_FreeEncoded); LOAD(ma, ASN1_Encode);
    LOAD(ma, ASN1_CreateDecoder); LOAD(ma, ASN1_CloseDecoder); LOAD(ma, ASN1_FreeDecoded); LOAD(ma, ASN1_Decode);
    LOAD(ma, ASN1_SetEncoderOption); LOAD(ma, ASN1_GetEncoderOption);
    LOAD(ma, ASN1BEREncExplicitTag); LOAD(ma, ASN1BEREncEndOfContents); LOAD(ma, ASN1BEREncBool);
    LOAD(ma, ASN1BEREncS32); LOAD(ma, ASN1BEREncU32); LOAD(ma, ASN1BEREncOctetString); LOAD(ma, ASN1BEREncObjectIdentifier2);
    LOAD(ma, ASN1BERDecExplicitTag); LOAD(ma, ASN1BERDecEndOfContents); LOAD(ma, ASN1BERDecBool);
    LOAD(ma, ASN1BERDecS32Val); LOAD(ma, ASN1BERDecU32Val); LOAD(ma, ASN1BERDecOctetString); LOAD(ma, ASN1BERDecObjectIdentifier2);
    if (ma && p_ASN1_CreateModule && p_ASN1_CloseModule && p_ASN1_CreateEncoder && p_ASN1_CloseEncoder &&
        p_ASN1_FreeEncoded && p_ASN1_Encode && p_ASN1_CreateDecoder && p_ASN1_CloseDecoder &&
        p_ASN1_FreeDecoded && p_ASN1_Decode && p_ASN1_SetEncoderOption && p_ASN1_GetEncoderOption &&
        p_ASN1BEREncExplicitTag && p_ASN1BEREncEndOfContents && p_ASN1BEREncBool && p_ASN1BEREncS32 &&
        p_ASN1BEREncU32 && p_ASN1BEREncOctetString && p_ASN1BEREncObjectIdentifier2 &&
        p_ASN1BERDecExplicitTag && p_ASN1BERDecEndOfContents && p_ASN1BERDecBool && p_ASN1BERDecS32Val &&
        p_ASN1BERDecU32Val && p_ASN1BERDecOctetString && p_ASN1BERDecObjectIdentifier2) {
        static const SW_ASN1FreeFn frees[1] = { a2_free_pdu0 };
        static const uint32_t sizes[1] = { (uint32_t)sizeof(SW_PDU0) };
        static SW_ASN1GenFn encs[1], decs[1];
        SW_ASN1BerEncFn ef = a2_enc_pdu0;
        SW_ASN1BerDecFn df = a2_dec_pdu0;
        memcpy(&encs[0], &ef, sizeof(ef));
        memcpy(&decs[0], &df, sizeof(df));
        A2.mod = p_ASN1_CreateModule(0x36395753u, 0x0400u /* DER */, 0, 1, encs, decs, frees, sizes, 0);
        if (A2.mod) {
            if (p_ASN1_CreateEncoder(A2.mod, &A2.enc, NULL, 0, NULL) == 0 &&
                p_ASN1_CreateDecoder(A2.mod, &A2.dec, NULL, 0, NULL) == 0) {
                A2.has_asn1 = 1;
            }
        }
    }

    LOAD(mx, CryptXmlFindAlgorithmInfo); LOAD(mx, CryptXmlOpenToEncode); LOAD(mx, CryptXmlOpenToDecode);
    LOAD(mx, CryptXmlAddObject); LOAD(mx, CryptXmlCreateReference); LOAD(mx, CryptXmlSetHMACSecret);
    LOAD(mx, CryptXmlSign); LOAD(mx, CryptXmlEncode); LOAD(mx, CryptXmlGetStatus); LOAD(mx, CryptXmlClose);
    if (mx && p_CryptXmlFindAlgorithmInfo && p_CryptXmlOpenToEncode && p_CryptXmlOpenToDecode &&
        p_CryptXmlAddObject && p_CryptXmlCreateReference && p_CryptXmlSetHMACSecret &&
        p_CryptXmlSign && p_CryptXmlEncode && p_CryptXmlGetStatus && p_CryptXmlClose) {
        A2.has_cxml = 1;
    }

    LOAD(mw, WinVerifyTrust); LOAD(mw, CryptCATAdminAcquireContext2); LOAD(mw, CryptCATAdminReleaseContext);
    LOAD(mw, CryptCATAdminCalcHashFromFileHandle2); LOAD(mw, CryptCATOpen); LOAD(mw, CryptCATClose);
    if (mw && p_WinVerifyTrust && p_CryptCATAdminAcquireContext2 && p_CryptCATAdminReleaseContext &&
        p_CryptCATAdminCalcHashFromFileHandle2) {
        A2.has_wt = 1;
    }

    ok = (A2.has_asn1 || A2.has_cxml || A2.has_wt);
    run_domain("msasn1_wintrust", seed, 7, ok, "nodll", a2_step);
    if (A2.dec && p_ASN1_CloseDecoder) p_ASN1_CloseDecoder(A2.dec);
    if (A2.enc && p_ASN1_CloseEncoder) p_ASN1_CloseEncoder(A2.enc);
    if (A2.mod && p_ASN1_CloseModule) p_ASN1_CloseModule(A2.mod);
    if (A2.sample_path[0]) DeleteFileW(A2.sample_path);
}

/* =========================================================================
 * 3. fuzz.wevtapi_etw: wevtapi.dll (EvtCreateBookmark/EvtRender/
 *    EvtCreateRenderContext/EvtOpenPublisherMetadata/EvtFormatMessage/
 *    EvtGetExtendedStatus) + advapi32.dll (EventRegister/Unregister/Enabled/
 *    Write/WriteString/WriteTransfer/EventActivityIdControl,
 *    RegisterTraceGuidsW/UnregisterTraceGuids) + tdh.dll (TdhGetEventInformation
 *    error paths + TdhFormatProperty primitive formatting).
 * ========================================================================= */
static EVT_HANDLE (WINAPI *p_EvtCreateBookmark)(LPCWSTR);
static BOOL (WINAPI *p_EvtRender)(EVT_HANDLE, EVT_HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD);
static EVT_HANDLE (WINAPI *p_EvtCreateRenderContext)(DWORD, LPCWSTR *, DWORD);
static EVT_HANDLE (WINAPI *p_EvtOpenPublisherMetadata)(EVT_HANDLE, LPCWSTR, LPCWSTR, LCID, DWORD);
static BOOL (WINAPI *p_EvtFormatMessage)(EVT_HANDLE, EVT_HANDLE, DWORD, DWORD, PEVT_VARIANT, DWORD, DWORD, LPWSTR, PDWORD);
static BOOL (WINAPI *p_EvtGetExtendedStatus)(DWORD, LPWSTR, PDWORD);
static BOOL (WINAPI *p_EvtClose)(EVT_HANDLE);

static ULONG (WINAPI *p_EventRegister)(LPCGUID, PENABLECALLBACK, PVOID, PREGHANDLE);
static ULONG (WINAPI *p_EventUnregister)(REGHANDLE);
static BOOLEAN (WINAPI *p_EventEnabled)(REGHANDLE, PCEVENT_DESCRIPTOR);
static BOOLEAN (WINAPI *p_EventProviderEnabled)(REGHANDLE, UCHAR, ULONGLONG);
static ULONG (WINAPI *p_EventWrite)(REGHANDLE, PCEVENT_DESCRIPTOR, ULONG, PEVENT_DATA_DESCRIPTOR);
static ULONG (WINAPI *p_EventWriteString)(REGHANDLE, UCHAR, ULONGLONG, PCWSTR);
static ULONG (WINAPI *p_EventWriteTransfer)(REGHANDLE, PCEVENT_DESCRIPTOR, LPCGUID, LPCGUID, ULONG, PEVENT_DATA_DESCRIPTOR);
static ULONG (WINAPI *p_EventActivityIdControl)(ULONG, LPGUID);
static ULONG (WINAPI *p_RegisterTraceGuidsW)(WMIDPREQUEST, PVOID, LPCGUID, ULONG, PTRACE_GUID_REGISTRATION, LPCWSTR, LPCWSTR, PTRACEHANDLE);
static ULONG (WINAPI *p_UnregisterTraceGuids)(TRACEHANDLE);
static UCHAR (WINAPI *p_GetTraceEnableLevel)(TRACEHANDLE);
static ULONG (WINAPI *p_GetTraceEnableFlags)(TRACEHANDLE);

static ULONG (WINAPI *p_TdhGetEventInformation)(PEVENT_RECORD, ULONG, PEVENT_FILTER_DESCRIPTOR, PTRACE_EVENT_INFO, PULONG);
static ULONG (WINAPI *p_TdhFormatProperty)(PTRACE_EVENT_INFO, PEVENT_MAP_INFO, ULONG, USHORT, USHORT, USHORT, USHORT, PBYTE, PULONG, PWCHAR, PUSHORT);

static ULONG WINAPI e3_wmi_cb(WMIDPREQUESTCODE req, PVOID ctx, ULONG *sz, PVOID buf)
{
    (void)req; (void)ctx; (void)sz; (void)buf;
    return ERROR_SUCCESS;
}

static struct {
    int has_wevt;
    int has_etw;
    int has_tdh;
    REGHANDLE reg;
    TRACEHANDLE treg;
} E3;

static void e3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        static const WCHAR *const bms[4] = {
            NULL,
            L"<BookmarkList><Bookmark Channel='Application' RecordId='42' IsCurrent='true'/></BookmarkList>",
            L"<BookmarkList><Bookmark Channel='System' RecordId='7' IsCurrent='false'/></BookmarkList>",
            L"<BrokenXml"
        };
        EVT_HANDLE h;
        if (!E3.has_wevt) { snprintf(v, vn, "evt_bm:no"); break; }
        SetLastError(0);
        h = p_EvtCreateBookmark(bms[a % 4]);
        if (h) {
            WCHAR out[256];
            DWORD used = 0, pcnt = 0;
            BOOL rok;
            memset(out, 0, sizeof(out));
            rok = p_EvtRender(NULL, h, EvtRenderBookmark, (b & 1) ? 8u : (DWORD)sizeof(out), out, &used, &pcnt);
            {
                DWORD gle = rok ? 0 : GetLastError();
                uint32_t h1 = (rok && used > 0) ? afnv(out, used <= sizeof(out) ? used : sizeof(out)) : 0;
                p_EvtClose(h);
                snprintf(v, vn, "evt_bm:%u,sm%u:ok,r%d,e%lu,u%lu,h%08lX", a % 4u, b & 1u, (int)rok, H(gle), H(used), H(h1));
            }
        } else {
            snprintf(v, vn, "evt_bm:%u:err%lu", a % 4u, H(GetLastError()));
        }
        break;
    }
    case 1: {
        LPCWSTR xps[2];
        EVT_HANDLE h;
        DWORD fl = (a % 4 == 0) ? EvtRenderContextSystem : ((a % 4 == 1) ? EvtRenderContextUser : EvtRenderContextValues);
        DWORD cnt = (fl == EvtRenderContextValues) ? ((a % 4 == 2) ? 2u : 0u) : 0u;
        xps[0] = L"Event/System/EventID";
        xps[1] = L"Event/System/Provider/@Name";
        if (!E3.has_wevt) { snprintf(v, vn, "evt_rc:no"); break; }
        SetLastError(0);
        h = p_EvtCreateRenderContext(cnt, cnt ? xps : NULL, fl);
        if (h) {
            BOOL cl = p_EvtClose(h);
            snprintf(v, vn, "evt_rc:%u:ok,cl%d", a % 4u, (int)cl);
        } else {
            snprintf(v, vn, "evt_rc:%u:err%lu", a % 4u, H(GetLastError()));
        }
        break;
    }
    case 2: {
        EVT_HANDLE pm;
        WCHAR buf[64];
        DWORD used = 0;
        BOOL fm_ok, ex_ok;
        DWORD e1, e2;
        if (!E3.has_wevt) { snprintf(v, vn, "evt_err:no"); break; }
        SetLastError(0);
        pm = p_EvtOpenPublisherMetadata(NULL, (a & 1) ? L"SW96-NoSuchPublisher-999" : L"", NULL, 0x0409, 0);
        e1 = pm ? 0 : GetLastError();
        if (pm) p_EvtClose(pm);
        SetLastError(0);
        fm_ok = p_EvtFormatMessage(NULL, NULL, 100, 0, NULL, EvtFormatMessageEvent, 64, buf, &used);
        e2 = fm_ok ? 0 : GetLastError();
        used = 0;
        ex_ok = p_EvtGetExtendedStatus(64, buf, &used);
        snprintf(v, vn, "evt_err:%u:pm%d/%lu,fm%d/%lu,ex%d", a & 1u, pm != NULL ? 1 : 0, H(e1), (int)fm_ok, H(e2), (int)ex_ok);
        break;
    }
    case 3: {
        EVENT_DESCRIPTOR ed;
        EVENT_DATA_DESCRIPTOR dd[2];
        DWORD val = a ^ (b << 8);
        WCHAR msg[24];
        ULONG rw1, rw2, rw3;
        BOOLEAN en1, en2;
        static const GUID act_g = { 0x9603AAA0u, 0x1111u, 0x2222u, { 1,2,3,4,5,6,7,8 } };
        if (!E3.has_etw || !E3.reg) { snprintf(v, vn, "etw_wr:no"); break; }
        memset(&ed, 0, sizeof(ed));
        ed.Id = (USHORT)(1 + (a % 10));
        ed.Version = 1;
        ed.Level = (UCHAR)(1 + (b % 5));
        ed.Keyword = 1ULL << (c % 8);
        en1 = p_EventEnabled(E3.reg, &ed);
        en2 = p_EventProviderEnabled(E3.reg, ed.Level, ed.Keyword);
        EventDataDescCreate(&dd[0], &val, sizeof(val));
        _snwprintf(msg, 24, L"ev_%u", d % 100u);
        EventDataDescCreate(&dd[1], msg, (ULONG)((wcslen(msg) + 1) * sizeof(WCHAR)));
        rw1 = p_EventWrite(E3.reg, &ed, 2, dd);
        rw2 = p_EventWriteString(E3.reg, ed.Level, ed.Keyword, msg);
        rw3 = p_EventWriteTransfer(E3.reg, &ed, &act_g, NULL, 1, dd);
        snprintf(v, vn, "etw_wr:en%d/%d,w%lu/%lu/%lu", (int)en1, (int)en2, H(rw1), H(rw2), H(rw3));
        break;
    }
    case 4: {
        GUID g0, g1, g2;
        ULONG r1, r2, r3, r4;
        if (!E3.has_etw) { snprintf(v, vn, "etw_act:no"); break; }
        g1.Data1 = 0x96030000u + (a % 16u);
        g1.Data2 = 0x2222u; g1.Data3 = 0x3333u;
        memset(g1.Data4, 0x44, 8);
        memset(&g0, 0, sizeof(g0));
        memset(&g2, 0, sizeof(g2));
        r1 = p_EventActivityIdControl(EVENT_ACTIVITY_CTRL_SET_ID, &g1);
        r2 = p_EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, &g2);
        r3 = p_EventActivityIdControl(EVENT_ACTIVITY_CTRL_CREATE_ID, &g0);
        r4 = p_EventActivityIdControl(99 /* invalid */, &g2);
        /* Restore deterministic zero activity ID */
        memset(&g0, 0, sizeof(g0));
        p_EventActivityIdControl(EVENT_ACTIVITY_CTRL_SET_ID, &g0);
        snprintf(v, vn, "etw_act:s%lu,g%lu,eq%d,cr%lu,inv%lu",
                 H(r1), H(r2), memcmp(&g1, &g2, sizeof(GUID)) == 0 ? 1 : 0, H(r3), H(r4));
        break;
    }
    case 5: {
        GUID prov = { 0x9603B000u + (a % 4u), 0x5555u, 0x6666u, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
        REGHANDLE rh = 0;
        ULONG r1, r2, r3;
        if (!E3.has_etw) { snprintf(v, vn, "etw_reg:no"); break; }
        r1 = p_EventRegister(&prov, NULL, NULL, &rh);
        r2 = (r1 == 0) ? p_EventUnregister(rh) : 999u;
        r3 = p_EventUnregister(0);
        {
            UCHAR lv = E3.treg ? p_GetTraceEnableLevel(E3.treg) : 255;
            ULONG fl = E3.treg ? p_GetTraceEnableFlags(E3.treg) : 999;
            snprintf(v, vn, "etw_reg:r%lu,u%lu,u0:%lu,lv%u,fl%lu", H(r1), H(r2), H(r3), (unsigned)lv, H(fl));
        }
        break;
    }
    case 6: {
        EVENT_RECORD er;
        BYTE ti_buf[128];
        ULONG sz = (a & 1) ? (ULONG)sizeof(ti_buf) : 0u;
        ULONG r1;
        if (!E3.has_tdh) { snprintf(v, vn, "tdh_i:no"); break; }
        memset(&er, 0, sizeof(er));
        er.EventHeader.Size = sizeof(EVENT_HEADER);
        er.EventHeader.ProviderId.Data1 = 0x9603DEADu;
        er.EventHeader.EventDescriptor.Id = (USHORT)(1 + (b % 5));
        r1 = p_TdhGetEventInformation((a % 4 == 0) ? NULL : &er, 0, NULL, sz ? (PTRACE_EVENT_INFO)ti_buf : NULL, &sz);
        snprintf(v, vn, "tdh_i:m%u:r%lu,sz%lu", a % 4u, H(r1), H(sz));
        break;
    }
    case 7: {
        TRACE_EVENT_INFO tei;
        WCHAR out[64];
        ULONG out_cch = 64;
        USHORT consumed = 0;
        ULONG r;
        char s1[48] = "-";
        if (!E3.has_tdh) { snprintf(v, vn, "tdh_f:no"); break; }
        memset(&tei, 0, sizeof(tei));
        memset(out, 0, sizeof(out));
        if ((a % 4) == 0) {
            uint32_t uv = 1000u + (b % 5000u);
            r = p_TdhFormatProperty(&tei, NULL, 8, 8 /* TDH_INTYPE_UINT32 */, 0 /* TDH_OUTTYPE_NULL */, 4, 4, (PBYTE)&uv, &out_cch, out, &consumed);
        } else if ((a % 4) == 1) {
            int32_t sv = -((int32_t)(b % 999) + 1);
            r = p_TdhFormatProperty(&tei, NULL, 8, 7 /* TDH_INTYPE_INT32 */, 0 /* TDH_OUTTYPE_NULL */, 4, 4, (PBYTE)&sv, &out_cch, out, &consumed);
        } else if ((a % 4) == 2) {
            uint32_t hv = 0xAB00u + (c & 0xFFu);
            r = p_TdhFormatProperty(&tei, NULL, 8, 20 /* TDH_INTYPE_HEXINT32 */, 18 /* TDH_OUTTYPE_HEXINT32 */, 4, 4, (PBYTE)&hv, &out_cch, out, &consumed);
        } else {
            static const WCHAR wstr[] = L"TdhStr";
            r = p_TdhFormatProperty(&tei, NULL, 8, 1 /* TDH_INTYPE_UNICODESTRING */, 1 /* TDH_OUTTYPE_STRING */,
                                    (USHORT)sizeof(wstr), (USHORT)sizeof(wstr), (PBYTE)wstr, &out_cch, out, &consumed);
        }
        if (r == ERROR_SUCCESS) w2a(out, 44, s1, sizeof(s1));
        snprintf(v, vn, "tdh_f:%u:r%lu,c%u,'%s'", a % 4u, H(r), (unsigned)consumed, s1);
        break;
    }
    }
}

static void fuzz_wevtapi_etw(void)
{
    const uint64_t seed = 0x9603455654570003ULL;
    HMODULE mw = LoadLibraryA("wevtapi.dll");
    HMODULE ma = LoadLibraryA("advapi32.dll");
    HMODULE mt = LoadLibraryA("tdh.dll");
    int ok = 0;
    memset(&E3, 0, sizeof(E3));
    LOAD(mw, EvtCreateBookmark); LOAD(mw, EvtRender); LOAD(mw, EvtCreateRenderContext);
    LOAD(mw, EvtOpenPublisherMetadata); LOAD(mw, EvtFormatMessage);
    LOAD(mw, EvtGetExtendedStatus); LOAD(mw, EvtClose);
    if (mw && p_EvtCreateBookmark && p_EvtRender && p_EvtCreateRenderContext &&
        p_EvtOpenPublisherMetadata && p_EvtFormatMessage && p_EvtGetExtendedStatus && p_EvtClose) {
        E3.has_wevt = 1;
    }

    LOAD(ma, EventRegister); LOAD(ma, EventUnregister); LOAD(ma, EventEnabled); LOAD(ma, EventProviderEnabled);
    LOAD(ma, EventWrite); LOAD(ma, EventWriteString); LOAD(ma, EventWriteTransfer); LOAD(ma, EventActivityIdControl);
    LOAD(ma, RegisterTraceGuidsW); LOAD(ma, UnregisterTraceGuids);
    LOAD(ma, GetTraceEnableLevel); LOAD(ma, GetTraceEnableFlags);
    if (ma && p_EventRegister && p_EventUnregister && p_EventEnabled && p_EventProviderEnabled &&
        p_EventWrite && p_EventWriteString && p_EventWriteTransfer && p_EventActivityIdControl &&
        p_RegisterTraceGuidsW && p_UnregisterTraceGuids && p_GetTraceEnableLevel && p_GetTraceEnableFlags) {
        static const GUID g_prov = { 0x96030001u, 0x1000u, 0x2000u, { 0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11 } };
        static const GUID g_wmi  = { 0x96030002u, 0x1000u, 0x2000u, { 0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x22 } };
        TRACE_GUID_REGISTRATION tgr;
        tgr.Guid = &g_wmi; tgr.RegHandle = NULL;
        p_EventRegister(&g_prov, NULL, NULL, &E3.reg);
        p_RegisterTraceGuidsW(e3_wmi_cb, NULL, &g_wmi, 1, &tgr, NULL, NULL, &E3.treg);
        E3.has_etw = 1;
    }

    LOAD(mt, TdhGetEventInformation); LOAD(mt, TdhFormatProperty);
    if (mt && p_TdhGetEventInformation && p_TdhFormatProperty) E3.has_tdh = 1;

    ok = (E3.has_wevt || E3.has_etw || E3.has_tdh);
    run_domain("wevtapi_etw", seed, 8, ok, "nodll", e3_step);
    if (E3.treg && p_UnregisterTraceGuids) p_UnregisterTraceGuids(E3.treg);
    if (E3.reg && p_EventUnregister) p_EventUnregister(E3.reg);
}

/* =========================================================================
 * 4. fuzz.setupapi_inf_cm: setupapi.dll (INF parser on temp deterministic
 *    .inf + append .inf, SetupDi device info list/properties, file queue) +
 *    cfgmgr32.dll (CM_MapCrToWin32Err, CM_Locate_DevNodeW error paths,
 *    CM_Get_DevNode_Status, CM_Get_Version).
 * ========================================================================= */
static HINF (WINAPI *p_SetupOpenInfFileW)(PCWSTR, PCWSTR, DWORD, PUINT);
static BOOL (WINAPI *p_SetupOpenAppendInfFileW)(PCWSTR, HINF, PUINT);
static void (WINAPI *p_SetupCloseInfFile)(HINF);
static LONG (WINAPI *p_SetupGetLineCountW)(HINF, PCWSTR);
static BOOL (WINAPI *p_SetupFindFirstLineW)(HINF, PCWSTR, PCWSTR, PINFCONTEXT);
static BOOL (WINAPI *p_SetupFindNextLine)(PINFCONTEXT, PINFCONTEXT);
static BOOL (WINAPI *p_SetupFindNextMatchLineW)(PINFCONTEXT, PCWSTR, PINFCONTEXT);
static BOOL (WINAPI *p_SetupGetLineByIndexW)(HINF, PCWSTR, DWORD, PINFCONTEXT);
static DWORD (WINAPI *p_SetupGetFieldCount)(PINFCONTEXT);
static BOOL (WINAPI *p_SetupGetStringFieldW)(PINFCONTEXT, DWORD, PWSTR, DWORD, PDWORD);
static BOOL (WINAPI *p_SetupGetIntField)(PINFCONTEXT, DWORD, PINT);
static BOOL (WINAPI *p_SetupGetMultiSzFieldW)(PINFCONTEXT, DWORD, PWSTR, DWORD, LPDWORD);
static BOOL (WINAPI *p_SetupGetBinaryField)(PINFCONTEXT, DWORD, PBYTE, DWORD, LPDWORD);
static BOOL (WINAPI *p_SetupGetLineTextW)(PINFCONTEXT, HINF, PCWSTR, PCWSTR, PWSTR, DWORD, PDWORD);
static HDEVINFO (WINAPI *p_SetupDiCreateDeviceInfoList)(const GUID *, HWND);
static BOOL (WINAPI *p_SetupDiDestroyDeviceInfoList)(HDEVINFO);
static BOOL (WINAPI *p_SetupDiCreateDeviceInfoW)(HDEVINFO, PCWSTR, const GUID *, PCWSTR, HWND, DWORD, PSP_DEVINFO_DATA);
static BOOL (WINAPI *p_SetupDiEnumDeviceInfo)(HDEVINFO, DWORD, PSP_DEVINFO_DATA);
static BOOL (WINAPI *p_SetupDiGetDeviceInstanceIdW)(HDEVINFO, PSP_DEVINFO_DATA, PWSTR, DWORD, PDWORD);
static BOOL (WINAPI *p_SetupDiSetDeviceRegistryPropertyW)(HDEVINFO, PSP_DEVINFO_DATA, DWORD, const BYTE *, DWORD);
static BOOL (WINAPI *p_SetupDiGetDeviceRegistryPropertyW)(HDEVINFO, PSP_DEVINFO_DATA, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
static BOOL (WINAPI *p_SetupDiDeleteDeviceInfo)(HDEVINFO, PSP_DEVINFO_DATA);
static HSPFILEQ (WINAPI *p_SetupOpenFileQueue)(void);
static BOOL (WINAPI *p_SetupCloseFileQueue)(HSPFILEQ);
static BOOL (WINAPI *p_SetupQueueCopyW)(HSPFILEQ, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, DWORD);
static BOOL (WINAPI *p_SetupQueueDeleteW)(HSPFILEQ, PCWSTR, PCWSTR);
static BOOL (WINAPI *p_SetupGetFileQueueCount)(HSPFILEQ, UINT, PUINT);

static DWORD (WINAPI *p_CM_MapCrToWin32Err)(CONFIGRET, DWORD);
static CONFIGRET (WINAPI *p_CM_Locate_DevNodeW)(PDEVINST, DEVINSTID_W, ULONG);
static CONFIGRET (WINAPI *p_CM_Get_DevNode_Status)(PULONG, PULONG, DEVINST, ULONG);
static WORD (WINAPI *p_CM_Get_Version)(void);

static const GUID G_SW96_DEVCLASS = { 0x9604C1A5u, 0x1234u, 0x5678u, { 0x9A,0xBC,0xDE,0xF0,0x12,0x34,0x56,0x78 } };

static struct {
    WCHAR inf_path[MAX_PATH];
    WCHAR app_path[MAX_PATH];
    HINF hinf;
    HDEVINFO hdi;
    int has_sp;
    int has_cm;
} S4;

static void s4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        static const WCHAR *const secs[5] = { L"Items", L"Nums", L"Multi", L"Bin", L"MissingSec" };
        LONG cnt;
        INFCONTEXT ctx;
        BOOL f1, f2 = FALSE;
        DWORD fc = 0;
        if (!S4.has_sp || S4.hinf == INVALID_HANDLE_VALUE) { snprintf(v, vn, "inf_ln:no"); break; }
        cnt = p_SetupGetLineCountW(S4.hinf, secs[a % 5]);
        memset(&ctx, 0, sizeof(ctx));
        f1 = p_SetupFindFirstLineW(S4.hinf, secs[a % 5], NULL, &ctx);
        if (f1) {
            fc = p_SetupGetFieldCount(&ctx);
            f2 = p_SetupFindNextLine(&ctx, &ctx);
        }
        snprintf(v, vn, "inf_ln:%u:cnt%ld,f%d/%d,fc%lu", a % 5u, (long)cnt, (int)f1, (int)f2, H(fc));
        break;
    }
    case 1: {
        INFCONTEXT ctx;
        WCHAR buf[64];
        DWORD req = 0;
        BOOL f, gs = FALSE;
        char sa[48] = "-";
        static const WCHAR *const keys[4] = { L"k1", L"k2", L"k_sub", L"nope" };
        if (!S4.has_sp || S4.hinf == INVALID_HANDLE_VALUE) { snprintf(v, vn, "inf_str:no"); break; }
        memset(&ctx, 0, sizeof(ctx));
        f = p_SetupFindFirstLineW(S4.hinf, L"Items", keys[a % 4], &ctx);
        if (f) {
            DWORD cap = (b % 3 == 0) ? 0u : ((b % 3 == 1) ? 4u : 64u);
            memset(buf, 0, sizeof(buf));
            SetLastError(0);
            gs = p_SetupGetStringFieldW(&ctx, 1u + (c % 2u), cap ? buf : NULL, cap, &req);
            if (gs && cap) w2a(buf, 44, sa, sizeof(sa));
            snprintf(v, vn, "inf_str:%u,cap%lu:g%d,e%lu,req%lu,'%s'",
                     a % 4u, H(cap), (int)gs, gs ? 0UL : H(GetLastError()), H(req), sa);
        } else {
            snprintf(v, vn, "inf_str:%u:nf", a % 4u);
        }
        break;
    }
    case 2: {
        INFCONTEXT ctx;
        int iv = -999;
        WCHAR msz[64];
        BYTE bin[16];
        DWORD r1 = 0, r2 = 0;
        BOOL ok_i = FALSE, ok_m = FALSE, ok_b = FALSE;
        if (!S4.has_sp || S4.hinf == INVALID_HANDLE_VALUE) { snprintf(v, vn, "inf_ty:no"); break; }
        if (p_SetupGetLineByIndexW(S4.hinf, L"Nums", a % 3u, &ctx)) {
            ok_i = p_SetupGetIntField(&ctx, 1, &iv);
        }
        memset(msz, 0, sizeof(msz));
        if (p_SetupFindFirstLineW(S4.hinf, L"Multi", L"m1", &ctx)) {
            ok_m = p_SetupGetMultiSzFieldW(&ctx, 1, msz, 64, &r1);
        }
        memset(bin, 0, sizeof(bin));
        if (p_SetupFindFirstLineW(S4.hinf, L"Bin", L"b1", &ctx)) {
            ok_b = p_SetupGetBinaryField(&ctx, 1, bin, (b & 1) ? 2u : 16u, &r2);
        }
        snprintf(v, vn, "inf_ty:%u:i%d/%d,m%d/%lu/%08lX,b%d/%lu/%08lX",
                 a % 3u, (int)ok_i, iv, (int)ok_m, H(r1), H(ok_m ? afnv(msz, r1 * sizeof(WCHAR)) : 0),
                 (int)ok_b, H(r2), H(ok_b ? afnv(bin, r2 <= 16 ? r2 : 16) : 0));
        break;
    }
    case 3: {
        INFCONTEXT ctx;
        WCHAR lt[64];
        DWORD req = 0;
        BOOL ok1 = FALSE, ok2 = FALSE;
        char sa[48] = "-";
        if (!S4.has_sp || S4.hinf == INVALID_HANDLE_VALUE) { snprintf(v, vn, "inf_mt:no"); break; }
        memset(lt, 0, sizeof(lt));
        if (p_SetupFindFirstLineW(S4.hinf, L"Items", L"dup", &ctx)) {
            ok1 = p_SetupFindNextMatchLineW(&ctx, L"dup", &ctx);
            ok2 = p_SetupGetLineTextW(&ctx, NULL, NULL, NULL, lt, 64, &req);
            if (ok2) w2a(lt, 44, sa, sizeof(sa));
        }
        {
            UINT eline = 0;
            HINF bad = p_SetupOpenInfFileW((a & 1) ? L"C:\\sw96_missing.inf" : S4.inf_path, NULL, (a & 1) ? INF_STYLE_WIN4 : 0u, &eline);
            DWORD gle = (bad == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
            if (bad != INVALID_HANDLE_VALUE) p_SetupCloseInfFile(bad);
            snprintf(v, vn, "inf_mt:m%d,lt%d,'%s',op%d/e%lu", (int)ok1, (int)ok2, sa, bad != INVALID_HANDLE_VALUE ? 1 : 0, H(gle));
        }
        break;
    }
    case 4: {
        SP_DEVINFO_DATA did;
        WCHAR inst[48];
        BOOL ok;
        if (!S4.has_sp || S4.hdi == INVALID_HANDLE_VALUE) { snprintf(v, vn, "di_mk:no"); break; }
        memset(&did, 0, sizeof(did));
        did.cbSize = sizeof(did);
        _snwprintf(inst, 48, L"ROOT\\SW96DEV\\%04u", a % 4u);
        SetLastError(0);
        ok = p_SetupDiCreateDeviceInfoW(S4.hdi, (b % 5 == 0) ? L"BAD\\ID\\TOO\\MANY\\PARTS\\X" : inst,
                                        &G_SW96_DEVCLASS, L"SW96 Test Device", NULL, 0, &did);
        snprintf(v, vn, "di_mk:%u,b%u:ok%d,e%lu", a % 4u, b % 5 == 0 ? 1u : 0u, (int)ok, ok ? 0UL : H(GetLastError()));
        break;
    }
    case 5: {
        SP_DEVINFO_DATA did;
        WCHAR idbuf[64];
        DWORD req = 0, rtype = 0;
        BOOL en, gid = FALSE, sp = FALSE, gp = FALSE;
        char sa[48] = "-";
        if (!S4.has_sp || S4.hdi == INVALID_HANDLE_VALUE) { snprintf(v, vn, "di_prp:no"); break; }
        memset(&did, 0, sizeof(did));
        did.cbSize = sizeof(did);
        en = p_SetupDiEnumDeviceInfo(S4.hdi, a % 4u, &did);
        if (en) {
            memset(idbuf, 0, sizeof(idbuf));
            gid = p_SetupDiGetDeviceInstanceIdW(S4.hdi, &did, idbuf, 64, &req);
            if (gid) w2a(idbuf, 44, sa, sizeof(sa));
            if (b & 1) {
                static const WCHAR fn[] = L"Friendly96";
                WCHAR out[32];
                memset(out, 0, sizeof(out));
                sp = p_SetupDiSetDeviceRegistryPropertyW(S4.hdi, &did, SPDRP_FRIENDLYNAME, (const BYTE *)fn, (DWORD)sizeof(fn));
                gp = p_SetupDiGetDeviceRegistryPropertyW(S4.hdi, &did, SPDRP_FRIENDLYNAME, &rtype, (PBYTE)out, sizeof(out), &req);
            } else {
                DWORD cf = 0x10u + (c % 8u), got = 0;
                sp = p_SetupDiSetDeviceRegistryPropertyW(S4.hdi, &did, SPDRP_CONFIGFLAGS, (const BYTE *)&cf, sizeof(cf));
                gp = p_SetupDiGetDeviceRegistryPropertyW(S4.hdi, &did, SPDRP_CONFIGFLAGS, &rtype, (PBYTE)&got, sizeof(got), &req);
            }
            if ((d % 7) == 0) p_SetupDiDeleteDeviceInfo(S4.hdi, &did);
            snprintf(v, vn, "di_prp:%u,k%u:gid%d,'%s',s%d,g%d,rt%lu", a % 4u, b & 1u, (int)gid, sa, (int)sp, (int)gp, H(rtype));
        } else {
            snprintf(v, vn, "di_prp:%u:end", a % 4u);
        }
        break;
    }
    case 6: {
        HSPFILEQ fq;
        UINT c_copy = 0, c_del = 0;
        BOOL q1 = FALSE, q2 = FALSE;
        if (!S4.has_sp) { snprintf(v, vn, "fq:no"); break; }
        fq = p_SetupOpenFileQueue();
        if (fq != INVALID_HANDLE_VALUE) {
            q1 = p_SetupQueueCopyW(fq, L"C:\\src", L"sub", L"a.bin", L"disk1", NULL, L"C:\\dst", L"b.bin", 0);
            q2 = p_SetupQueueDeleteW(fq, L"C:\\dst", L"old.bin");
            p_SetupGetFileQueueCount(fq, FILEOP_COPY, &c_copy);
            p_SetupGetFileQueueCount(fq, FILEOP_DELETE, &c_del);
            p_SetupCloseFileQueue(fq);
            snprintf(v, vn, "fq:ok,q%d/%d,cnt%u/%u", (int)q1, (int)q2, c_copy, c_del);
        } else {
            snprintf(v, vn, "fq:err%lu", H(GetLastError()));
        }
        break;
    }
    case 7: {
        static const CONFIGRET crs[8] = {
            CR_SUCCESS, CR_OUT_OF_MEMORY, CR_INVALID_POINTER, CR_INVALID_DEVNODE,
            CR_NO_SUCH_DEVNODE, CR_BUFFER_SMALL, CR_ACCESS_DENIED, 0xFFFFFFFFu
        };
        DWORD werr;
        DEVINST di = 0;
        CONFIGRET rloc, rst;
        ULONG st = 0, prob = 0;
        WORD ver;
        if (!S4.has_cm) { snprintf(v, vn, "cm:no"); break; }
        werr = p_CM_MapCrToWin32Err(crs[a % 8], 0x1234u);
        rloc = p_CM_Locate_DevNodeW(&di, (b % 3 == 0) ? L"SW96\\NONEXISTENT\\0000" : ((b % 3 == 1) ? L"BAD\\ID\\X\\Y\\Z" : L""),
                                    (c & 1) ? CM_LOCATE_DEVNODE_PHANTOM : 0x80000000u);
        rst = p_CM_Get_DevNode_Status(&st, &prob, (d & 1) ? 0u : 0xDEADu, 0);
        ver = p_CM_Get_Version();
        snprintf(v, vn, "cm:cr%u->%lu,loc%lX,st%lX,v%04X", a % 8u, H(werr), H(rloc), H(rst), (unsigned)ver);
        break;
    }
    }
}

static void fuzz_setupapi_inf_cm(void)
{
    const uint64_t seed = 0x9604534554550004ULL;
    HMODULE ms = LoadLibraryA("setupapi.dll");
    HMODULE mc = LoadLibraryA("cfgmgr32.dll");
    static const char inf1[] =
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n\r\n"
        "[Items]\r\nk1 = Alpha, Beta\r\nk2 = \"Quoted,Val\", Second\r\nk_sub = %Greeting%, World\r\ndup = first\r\ndup = second\r\n\r\n"
        "[Nums]\r\nn0 = 42\r\nn1 = -17\r\nn2 = 0x100\r\n\r\n"
        "[Multi]\r\nm1 = one, two, three\r\n\r\n"
        "[Bin]\r\nb1 = 01, 23, 45, 67, 89, AB\r\n\r\n"
        "[Strings]\r\nGreeting = \"HelloInf\"\r\n";
    static const char inf2[] =
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n\r\n"
        "[Items]\r\napp_k = AppendedVal\r\n";
    int ok = 0;
    memset(&S4, 0, sizeof(S4));
    S4.hinf = INVALID_HANDLE_VALUE;
    S4.hdi = INVALID_HANDLE_VALUE;
    tmp_path(S4.inf_path, MAX_PATH, L"sw96_test.inf");
    tmp_path(S4.app_path, MAX_PATH, L"sw96_app.inf");
    if (S4.inf_path[0]) write_temp_file(S4.inf_path, inf1, (DWORD)(sizeof(inf1) - 1));
    if (S4.app_path[0]) write_temp_file(S4.app_path, inf2, (DWORD)(sizeof(inf2) - 1));

    LOAD(ms, SetupOpenInfFileW); LOAD(ms, SetupOpenAppendInfFileW); LOAD(ms, SetupCloseInfFile);
    LOAD(ms, SetupGetLineCountW); LOAD(ms, SetupFindFirstLineW); LOAD(ms, SetupFindNextLine);
    LOAD(ms, SetupFindNextMatchLineW); LOAD(ms, SetupGetLineByIndexW); LOAD(ms, SetupGetFieldCount);
    LOAD(ms, SetupGetStringFieldW); LOAD(ms, SetupGetIntField); LOAD(ms, SetupGetMultiSzFieldW);
    LOAD(ms, SetupGetBinaryField); LOAD(ms, SetupGetLineTextW);
    LOAD(ms, SetupDiCreateDeviceInfoList); LOAD(ms, SetupDiDestroyDeviceInfoList);
    LOAD(ms, SetupDiCreateDeviceInfoW); LOAD(ms, SetupDiEnumDeviceInfo);
    LOAD(ms, SetupDiGetDeviceInstanceIdW); LOAD(ms, SetupDiSetDeviceRegistryPropertyW);
    LOAD(ms, SetupDiGetDeviceRegistryPropertyW); LOAD(ms, SetupDiDeleteDeviceInfo);
    LOAD(ms, SetupOpenFileQueue); LOAD(ms, SetupCloseFileQueue);
    LOAD(ms, SetupQueueCopyW); LOAD(ms, SetupQueueDeleteW); LOAD(ms, SetupGetFileQueueCount);
    if (ms && p_SetupOpenInfFileW && p_SetupOpenAppendInfFileW && p_SetupCloseInfFile &&
        p_SetupGetLineCountW && p_SetupFindFirstLineW && p_SetupFindNextLine &&
        p_SetupFindNextMatchLineW && p_SetupGetLineByIndexW && p_SetupGetFieldCount &&
        p_SetupGetStringFieldW && p_SetupGetIntField && p_SetupGetMultiSzFieldW &&
        p_SetupGetBinaryField && p_SetupGetLineTextW &&
        p_SetupDiCreateDeviceInfoList && p_SetupDiDestroyDeviceInfoList &&
        p_SetupDiCreateDeviceInfoW && p_SetupDiEnumDeviceInfo &&
        p_SetupDiGetDeviceInstanceIdW && p_SetupDiSetDeviceRegistryPropertyW &&
        p_SetupDiGetDeviceRegistryPropertyW && p_SetupDiDeleteDeviceInfo &&
        p_SetupOpenFileQueue && p_SetupCloseFileQueue && p_SetupQueueCopyW &&
        p_SetupQueueDeleteW && p_SetupGetFileQueueCount) {
        UINT eline = 0;
        S4.hinf = p_SetupOpenInfFileW(S4.inf_path, NULL, INF_STYLE_WIN4, &eline);
        if (S4.hinf != INVALID_HANDLE_VALUE) p_SetupOpenAppendInfFileW(S4.app_path, S4.hinf, &eline);
        S4.hdi = p_SetupDiCreateDeviceInfoList(&G_SW96_DEVCLASS, NULL);
        S4.has_sp = 1;
    }

    LOAD(mc, CM_MapCrToWin32Err); LOAD(mc, CM_Locate_DevNodeW);
    LOAD(mc, CM_Get_DevNode_Status); LOAD(mc, CM_Get_Version);
    if (mc && p_CM_MapCrToWin32Err && p_CM_Locate_DevNodeW && p_CM_Get_DevNode_Status && p_CM_Get_Version) {
        S4.has_cm = 1;
    }

    ok = (S4.has_sp || S4.has_cm);
    run_domain("setupapi_inf_cm", seed, 8, ok, "nodll", s4_step);
    if (S4.hdi != INVALID_HANDLE_VALUE && p_SetupDiDestroyDeviceInfoList) p_SetupDiDestroyDeviceInfoList(S4.hdi);
    if (S4.hinf != INVALID_HANDLE_VALUE && p_SetupCloseInfFile) p_SetupCloseInfFile(S4.hinf);
    if (S4.inf_path[0]) DeleteFileW(S4.inf_path);
    if (S4.app_path[0]) DeleteFileW(S4.app_path);
}

/* =========================================================================
 * 5. fuzz.dcomp_d3d10_dxgi: dcomp.dll (headless DCompositionCreateDevice/2/3
 *    with NULL rendering device, visuals/clips/transforms/animations/Commit),
 *    d3d10.dll/d3d10_1.dll (D3D10CreateBlob, D3D10StateBlockMask*, WARP/NULL
 *    D3D10CreateDevice/1), dxgi.dll (CreateDXGIFactory1/2, EnumWarpAdapter
 *    Vendor/Device/Flags, CheckFeatureSupport, MakeWindowAssociation).
 *    Zero GPU name/VRAM/LUID logged.
 * ========================================================================= */
static const GUID G_IID_IDCompDev   = { 0xC37EA93Au, 0xE7AAu, 0x450Du, { 0xB1,0x6F,0x97,0x46,0xCB,0x04,0x07,0xF3 } };
static const GUID G_IID_IDCompDev2  = { 0x75F6468Du, 0x1B8Eu, 0x447Cu, { 0x9B,0xC6,0x75,0xFE,0xA8,0x0B,0x5B,0x25 } };
static const GUID G_IID_IDCompDev3  = { 0x0987CB06u, 0xF916u, 0x48BFu, { 0x8D,0x35,0xCE,0x76,0x41,0x78,0x1B,0xD9 } };
static const GUID G_IID_DXGIFac1    = { 0x770AAE78u, 0xF26Fu, 0x4DBAu, { 0xA8,0x29,0x25,0x3C,0x83,0xD1,0xB3,0x87 } };
static const GUID G_IID_DXGIFac2    = { 0x50C83A1Cu, 0xE072u, 0x4C48u, { 0x87,0xB0,0x36,0x30,0xFA,0x36,0xA6,0xD0 } };
static const GUID G_IID_DXGIFac4    = { 0x1BC6EA02u, 0xEF36u, 0x464Fu, { 0xBF,0x0C,0x21,0xCA,0x39,0xE5,0x16,0x8A } };
static const GUID G_IID_DXGIFac5    = { 0x7632E1F5u, 0xEE65u, 0x4DCAu, { 0x87,0xFD,0x84,0xCD,0x75,0xF8,0x83,0x8D } };
static const GUID G_IID_DXGIAdp1    = { 0x29038F61u, 0x3839u, 0x4626u, { 0x91,0xFD,0x08,0x68,0x79,0x01,0x1A,0x05 } };
static const GUID G_IID_BOGUS       = { 0x9605DEADu, 0xBEEFu, 0xCAFEu, { 1,2,3,4,5,6,7,8 } };

typedef struct { float _11, _12, _21, _22, _31, _32; } SW_MAT32;
typedef struct { float left, top, right, bottom; } SW_RECTF;

/* Verified COM ABI vtable slot signatures for IDCompositionDevice2 / Visual / Transform / Clip / Animation */
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_Commit)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_CreateObj)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_CreateGrp)(void *, void **, UINT, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_SetF)(void *, float);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_SetP)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_SetU)(void *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_SetMat)(void *, const SW_MAT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_SetMatEl)(void *, int, int, float);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_SetRect)(void *, const SW_RECTF *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_AddVis)(void *, void *, BOOL, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_AnimReset)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_AnimCubic)(void *, double, float, float, float, float);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_AnimSin)(void *, double, float, float, float, float);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_AnimRep)(void *, double, double);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DC_AnimEnd)(void *, double, float);

static HRESULT (WINAPI *p_DCompositionCreateDevice)(void *, REFIID, void **);
static HRESULT (WINAPI *p_DCompositionCreateDevice2)(void *, REFIID, void **);
static HRESULT (WINAPI *p_DCompositionCreateDevice3)(void *, REFIID, void **);
static HRESULT (WINAPI *p_DCompositionCreateSurfaceHandle)(DWORD, SECURITY_ATTRIBUTES *, HANDLE *);

static HRESULT (WINAPI *p_D3D10CreateBlob)(SIZE_T, ID3D10Blob **);
static HRESULT (WINAPI *p_D3D10StateBlockMaskEnableAll)(D3D10_STATE_BLOCK_MASK *);
static HRESULT (WINAPI *p_D3D10StateBlockMaskDisableAll)(D3D10_STATE_BLOCK_MASK *);
static HRESULT (WINAPI *p_D3D10StateBlockMaskEnableCapture)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT, UINT);
static HRESULT (WINAPI *p_D3D10StateBlockMaskDisableCapture)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT, UINT);
static HRESULT (WINAPI *p_D3D10StateBlockMaskUnion)(D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *);
static HRESULT (WINAPI *p_D3D10StateBlockMaskIntersect)(D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *);
static HRESULT (WINAPI *p_D3D10StateBlockMaskDifference)(D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *);
static BOOL (WINAPI *p_D3D10StateBlockMaskGetSetting)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT);
static HRESULT (WINAPI *p_D3D10CreateDevice)(IDXGIAdapter *, D3D10_DRIVER_TYPE, HMODULE, UINT, UINT, ID3D10Device **);
static HRESULT (WINAPI *p_D3D10CreateDevice1)(IDXGIAdapter *, D3D10_DRIVER_TYPE, HMODULE, UINT, D3D10_FEATURE_LEVEL1, UINT, ID3D10Device1 **);

static HRESULT (WINAPI *p_CreateDXGIFactory1)(REFIID, void **);
static HRESULT (WINAPI *p_CreateDXGIFactory2)(UINT, REFIID, void **);

static struct {
    HWND host;
    void *dc2;
    void *vis[3];
    void *anim;
    ID3D10Device *d3d;
    IDXGIFactory1 *fac1;
    D3D10_STATE_BLOCK_MASK sbm[2];
    int has_dc;
    int has_d3d;
    int has_dxgi;
} G5;

static void g5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        void *p = NULL;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL;
        HANDLE sh = NULL;
        if (!G5.has_dc) { snprintf(v, vn, "dc_mk:no"); break; }
        if (p_DCompositionCreateDevice) {
            h1 = p_DCompositionCreateDevice(NULL, (a & 1) ? &G_IID_IDCompDev : &G_IID_BOGUS, (a & 2) ? &p : NULL);
            com_clear(&p);
        }
        if (p_DCompositionCreateDevice3) {
            h2 = p_DCompositionCreateDevice3(NULL, (b & 1) ? &G_IID_IDCompDev3 : &G_IID_BOGUS, &p);
            com_clear(&p);
        }
        if (p_DCompositionCreateSurfaceHandle) {
            h3 = p_DCompositionCreateSurfaceHandle((c & 1) ? 0x0003u /* ALL_ACCESS */ : 0xFFFF0000u, NULL, &sh);
            if (SUCCEEDED(h3) && sh) CloseHandle(sh);
        }
        snprintf(v, vn, "dc_mk:a%u,b%u,c%u:%08lX,%08lX,%08lX", a & 3u, b & 1u, c & 1u, H(h1), H(h2), H(h3));
        break;
    }
    case 1: {
        void *v0 = G5.vis[a % 3], *v1 = G5.vis[b % 3];
        HRESULT h1, h2, h3, h4, h5;
        SW_MAT32 mat = { 1.0f, 0.0f, 0.0f, 1.0f, (float)(c % 20), (float)(d % 20) };
        SW_RECTF rc = { 0.0f, 0.0f, (float)(10 + (c % 50)), (float)(10 + (d % 50)) };
        if (!G5.dc2 || !v0 || !v1) { snprintf(v, vn, "dc_vis:no"); break; }
        /* IDCompositionVisual: slot 4 SetOffsetX(float), slot 6 SetOffsetY(float), slot 8 SetTransform(mat),
         * slot 11 SetBitmapInterpolationMode, slot 12 SetBorderMode, slot 14 SetClip(rect),
         * slot 16 AddVisual, slot 17 RemoveVisual, slot 18 RemoveAllVisuals, slot 19 SetCompositeMode */
        h1 = VCALL(v0, 4, PFN_DC_SetF)(v0, (float)(c % 100));
        h2 = VCALL(v0, 8, PFN_DC_SetMat)(v0, &mat);
        h3 = VCALL(v0, 14, PFN_DC_SetRect)(v0, &rc);
        if ((d % 3) == 0) h4 = VCALL(v0, 16, PFN_DC_AddVis)(v0, v1, FALSE, NULL);
        else if ((d % 3) == 1) h4 = VCALL(v0, 17, PFN_DC_SetP)(v0, v1);
        else h4 = VCALL(v0, 18, PFN_DC_Commit)(v0);
        h5 = VCALL(v0, 19, PFN_DC_SetU)(v0, (c % 4));
        snprintf(v, vn, "dc_vis:%u/%u,o%u:%08lX,%08lX,%08lX,%08lX,%08lX",
                 a % 3u, b % 3u, d % 3u, H(h1), H(h2), H(h3), H(h4), H(h5));
        break;
    }
    case 2: {
        void *xf = NULL, *cl = NULL, *grp = NULL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL, h5 = E_FAIL;
        if (!G5.dc2) { snprintf(v, vn, "dc_xf:no"); break; }
        if ((a % 4) == 0) {
            h1 = VCALL(G5.dc2, 10, PFN_DC_CreateObj)(G5.dc2, &xf);
            if (SUCCEEDED(h1) && xf) h2 = VCALL(xf, 4, PFN_DC_SetF)(xf, (float)(b % 50));
        } else if ((a % 4) == 1) {
            h1 = VCALL(G5.dc2, 11, PFN_DC_CreateObj)(G5.dc2, &xf);
            if (SUCCEEDED(h1) && xf) h2 = VCALL(xf, 4, PFN_DC_SetF)(xf, 1.5f);
        } else if ((a % 4) == 2) {
            h1 = VCALL(G5.dc2, 12, PFN_DC_CreateObj)(G5.dc2, &xf);
            if (SUCCEEDED(h1) && xf) h2 = VCALL(xf, 4, PFN_DC_SetF)(xf, (float)(b % 360));
        } else {
            h1 = VCALL(G5.dc2, 14, PFN_DC_CreateObj)(G5.dc2, &xf);
            if (SUCCEEDED(h1) && xf) {
                /* IDCompositionMatrixTransform: slot 3 SetMatrix, slot 4 SetMatrixElement(anim), slot 5 SetMatrixElement(float) */
                h2 = VCALL(xf, 5, PFN_DC_SetMatEl)(xf, (int)(b % 4), (int)(c % 3), 2.0f);
            }
        }
        if (xf) {
            void *arr[1];
            arr[0] = xf;
            h3 = VCALL(G5.dc2, 15, PFN_DC_CreateGrp)(G5.dc2, arr, (c & 1) ? 1u : 0u, &grp);
        }
        h4 = VCALL(G5.dc2, 22, PFN_DC_CreateObj)(G5.dc2, &cl);
        if (SUCCEEDED(h4) && cl) {
            /* IDCompositionRectangleClip: slot 4 SetLeft(float), slot 6 SetTop(float), slot 8 SetRight(float), slot 10 SetBottom(float) */
            VCALL(cl, 4, PFN_DC_SetF)(cl, 1.0f);
            VCALL(cl, 10, PFN_DC_SetF)(cl, 64.0f);
            if (G5.vis[0]) h5 = VCALL(G5.vis[0], 13, PFN_DC_SetP)(G5.vis[0], cl);
        }
        com_rel(grp);
        com_rel(xf);
        com_rel(cl);
        snprintf(v, vn, "dc_xf:k%u:%08lX,%08lX,%08lX,%08lX,%08lX", a % 4u, H(h1), H(h2), H(h3), H(h4), H(h5));
        break;
    }
    case 3: {
        HRESULT h1, h2, h3, h4, hc;
        if (!G5.dc2 || !G5.anim) { snprintf(v, vn, "dc_an:no"); break; }
        /* IDCompositionAnimation: 3 Reset, 4 SetAbsoluteBeginTime, 5 AddCubic, 6 AddSinusoidal, 7 AddRepeat, 8 End */
        h1 = VCALL(G5.anim, 3, PFN_DC_AnimReset)(G5.anim);
        h2 = VCALL(G5.anim, 5, PFN_DC_AnimCubic)(G5.anim, 0.0, 0.0f, 1.0f, 0.0f, 0.0f);
        if (a & 1) h3 = VCALL(G5.anim, 6, PFN_DC_AnimSin)(G5.anim, (b & 1) ? 0.5 : -1.0, 1.0f, 2.0f, 1.0f, 0.0f);
        else h3 = VCALL(G5.anim, 7, PFN_DC_AnimRep)(G5.anim, (b & 1) ? 1.0 : 0.0, 0.5);
        h4 = VCALL(G5.anim, 8, PFN_DC_AnimEnd)(G5.anim, (c & 1) ? 2.0 : 0.1, 10.0f);
        hc = VCALL(G5.dc2, 3, PFN_DC_Commit)(G5.dc2);
        snprintf(v, vn, "dc_an:%u/%u/%u:%08lX,%08lX,%08lX,%08lX,cm%08lX",
                 a & 1u, b & 1u, c & 1u, H(h1), H(h2), H(h3), H(h4), H(hc));
        break;
    }
    case 4: {
        ID3D10Blob *bl = NULL;
        SIZE_T sz = (a % 4 == 0) ? 0u : ((a % 4 == 1) ? 16u : ((a % 4 == 2) ? 256u : 4096u));
        HRESULT hr;
        if (!G5.has_d3d || !p_D3D10CreateBlob) { snprintf(v, vn, "d3d_bl:no"); break; }
        hr = p_D3D10CreateBlob(sz, (b % 5 == 0) ? NULL : &bl);
        if (SUCCEEDED(hr) && bl) {
            SIZE_T got = ID3D10Blob_GetBufferSize(bl);
            BYTE *ptr = (BYTE *)ID3D10Blob_GetBufferPointer(bl);
            uint32_t h1 = 0;
            if (ptr && got > 0) {
                for (SIZE_T i = 0; i < got; i++) ptr[i] = (BYTE)((c + i * 7u) & 0xFFu);
                h1 = afnv(ptr, got);
            }
            ID3D10Blob_Release(bl);
            snprintf(v, vn, "d3d_bl:%lu:ok,g%lu,h%08lX", H(sz), H(got), H(h1));
        } else {
            snprintf(v, vn, "d3d_bl:%lu,n%u:hr%08lX", H(sz), b % 5 == 0 ? 1u : 0u, H(hr));
        }
        break;
    }
    case 5: {
        static const D3D10_DEVICE_STATE_TYPES stypes[6] = {
            D3D10_DST_SO_BUFFERS, D3D10_DST_OM_RENDER_TARGETS, D3D10_DST_OM_DEPTH_STENCIL_STATE,
            D3D10_DST_VS, D3D10_DST_PS_SAMPLERS, D3D10_DST_RS_VIEWPORTS
        };
        D3D10_STATE_BLOCK_MASK res;
        HRESULT h1 = E_FAIL, h2 = E_FAIL;
        BOOL gs = FALSE;
        int sl = (int)(a & 1u);
        if (!G5.has_d3d) { snprintf(v, vn, "d3d_sb:no"); break; }
        memset(&res, 0, sizeof(res));
        if ((b % 5) == 0) h1 = p_D3D10StateBlockMaskEnableAll(&G5.sbm[sl]);
        else if ((b % 5) == 1) h1 = p_D3D10StateBlockMaskDisableAll(&G5.sbm[sl]);
        else if ((b % 5) == 2) h1 = p_D3D10StateBlockMaskEnableCapture(&G5.sbm[sl], stypes[c % 6], d % 4u, 1u + (c % 4u));
        else if ((b % 5) == 3) h1 = p_D3D10StateBlockMaskDisableCapture(&G5.sbm[sl], stypes[c % 6], d % 4u, 1u + (c % 4u));
        else {
            if ((c % 3) == 0) h1 = p_D3D10StateBlockMaskUnion(&G5.sbm[0], &G5.sbm[1], &res);
            else if ((c % 3) == 1) h1 = p_D3D10StateBlockMaskIntersect(&G5.sbm[0], &G5.sbm[1], &res);
            else h1 = p_D3D10StateBlockMaskDifference(&G5.sbm[0], &G5.sbm[1], &res);
            G5.sbm[sl] = res;
        }
        gs = p_D3D10StateBlockMaskGetSetting(&G5.sbm[sl], stypes[c % 6], d % 4u);
        h2 = p_D3D10StateBlockMaskEnableCapture(NULL, D3D10_DST_VS, 0, 1);
        snprintf(v, vn, "d3d_sb:%d,o%u:%08lX,gs%d,n%08lX,h%08lX",
                 sl, b % 5u, H(h1), (int)gs, H(h2), H(afnv(&G5.sbm[sl], sizeof(G5.sbm[sl]))));
        break;
    }
    case 6: {
        ID3D10Device *dev = NULL;
        HRESULT hr = E_NOTIMPL;
        int m = (int)(a % 4);
        if (!G5.has_d3d || !p_D3D10CreateDevice) { snprintf(v, vn, "d3d_dv:no"); break; }
        if (m == 0) hr = p_D3D10CreateDevice(NULL, D3D10_DRIVER_TYPE_NULL, NULL, 0, D3D10_SDK_VERSION, &dev);
        else if (m == 1) hr = p_D3D10CreateDevice(NULL, D3D10_DRIVER_TYPE_WARP, NULL, 0, D3D10_SDK_VERSION, &dev);
        else if (m == 2) hr = p_D3D10CreateDevice(NULL, D3D10_DRIVER_TYPE_NULL, NULL, 0xFFFF0000u, D3D10_SDK_VERSION, &dev);
        else hr = p_D3D10CreateDevice(NULL, D3D10_DRIVER_TYPE_NULL, NULL, 0, 0xDEADu, &dev);
        if (dev) ID3D10Device_Release(dev);
        snprintf(v, vn, "d3d_dv:m%d:hr%08lX,ok%d", m, H(hr), dev != NULL ? 1 : 0);
        break;
    }
    case 7: {
        HRESULT h1 = E_FAIL, h2 = E_FAIL;
        UINT fmt_sup = 0;
        if (!G5.d3d) { snprintf(v, vn, "d3d_ob:no"); break; }
        if ((a % 4) == 0) {
            D3D10_BUFFER_DESC bd;
            ID3D10Buffer *buf = NULL;
            memset(&bd, 0, sizeof(bd));
            bd.ByteWidth = (b & 1) ? 64u : 0u;
            bd.Usage = D3D10_USAGE_DEFAULT;
            bd.BindFlags = D3D10_BIND_VERTEX_BUFFER;
            h1 = ID3D10Device_CreateBuffer(G5.d3d, &bd, NULL, &buf);
            if (buf) ID3D10Buffer_Release(buf);
        } else if ((a % 4) == 1) {
            D3D10_BLEND_DESC bld;
            ID3D10BlendState *bs = NULL;
            memset(&bld, 0, sizeof(bld));
            bld.SrcBlend = D3D10_BLEND_ONE;
            bld.DestBlend = D3D10_BLEND_ZERO;
            bld.BlendOp = D3D10_BLEND_OP_ADD;
            bld.SrcBlendAlpha = D3D10_BLEND_ONE;
            bld.DestBlendAlpha = D3D10_BLEND_ZERO;
            bld.BlendOpAlpha = D3D10_BLEND_OP_ADD;
            bld.RenderTargetWriteMask[0] = D3D10_COLOR_WRITE_ENABLE_ALL;
            h1 = ID3D10Device_CreateBlendState(G5.d3d, &bld, &bs);
            if (bs) ID3D10BlendState_Release(bs);
        } else if ((a % 4) == 2) {
            D3D10_RASTERIZER_DESC rd;
            ID3D10RasterizerState *rs = NULL;
            memset(&rd, 0, sizeof(rd));
            rd.FillMode = D3D10_FILL_SOLID;
            rd.CullMode = D3D10_CULL_BACK;
            rd.DepthClipEnable = TRUE;
            h1 = ID3D10Device_CreateRasterizerState(G5.d3d, &rd, &rs);
            if (rs) ID3D10RasterizerState_Release(rs);
        } else {
            D3D10_SAMPLER_DESC sd;
            ID3D10SamplerState *ss = NULL;
            memset(&sd, 0, sizeof(sd));
            sd.Filter = D3D10_FILTER_MIN_MAG_MIP_LINEAR;
            sd.AddressU = D3D10_TEXTURE_ADDRESS_CLAMP;
            sd.AddressV = D3D10_TEXTURE_ADDRESS_CLAMP;
            sd.AddressW = D3D10_TEXTURE_ADDRESS_CLAMP;
            sd.ComparisonFunc = D3D10_COMPARISON_NEVER;
            sd.MaxLOD = 3.402823466e+38f;
            h1 = ID3D10Device_CreateSamplerState(G5.d3d, &sd, &ss);
            if (ss) ID3D10SamplerState_Release(ss);
        }
        h2 = ID3D10Device_CheckFormatSupport(G5.d3d, (c & 1) ? DXGI_FORMAT_R8G8B8A8_UNORM : DXGI_FORMAT_UNKNOWN, &fmt_sup);
        snprintf(v, vn, "d3d_ob:k%u:%08lX,fs%08lX:%d", a % 4u, H(h1), H(h2), fmt_sup != 0 ? 1 : 0);
        break;
    }
    case 8: {
        void *p = NULL;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL;
        if (!G5.has_dxgi) { snprintf(v, vn, "dxgi_f:no"); break; }
        if (p_CreateDXGIFactory1) {
            h1 = p_CreateDXGIFactory1((a & 1) ? &G_IID_DXGIFac1 : &G_IID_BOGUS, &p);
            com_clear(&p);
        }
        if (p_CreateDXGIFactory2) {
            h2 = p_CreateDXGIFactory2((b & 1) ? 0u : 0xFFFF0000u, (c & 1) ? &G_IID_DXGIFac2 : &G_IID_BOGUS, &p);
            com_clear(&p);
        }
        if (G5.fac1 && G5.host) {
            HWND got = NULL;
            h3 = IDXGIFactory1_MakeWindowAssociation(G5.fac1, G5.host, (d & 1) ? DXGI_MWA_NO_ALT_ENTER : 0u);
            IDXGIFactory1_GetWindowAssociation(G5.fac1, &got);
            snprintf(v, vn, "dxgi_f:%08lX,%08lX,mwa%08lX,eq%d", H(h1), H(h2), H(h3), got == G5.host ? 1 : 0);
            break;
        }
        snprintf(v, vn, "dxgi_f:%08lX,%08lX", H(h1), H(h2));
        break;
    }
    case 9: {
        void *f4 = NULL, *f5 = NULL;
        HRESULT hw = E_NOTIMPL, hc1 = E_NOTIMPL, hc2 = E_NOTIMPL;
        UINT vid = 0, did = 0, sw = 0;
        if (!G5.fac1) { snprintf(v, vn, "dxgi_w:no"); break; }
        if (SUCCEEDED(VCALL(G5.fac1, 0, PFN_QI)(G5.fac1, &G_IID_DXGIFac4, &f4)) && f4) {
            IDXGIAdapter1 *adp = NULL;
            hw = IDXGIFactory4_EnumWarpAdapter((IDXGIFactory4 *)f4, &G_IID_DXGIAdp1, (void **)&adp);
            if (SUCCEEDED(hw) && adp) {
                DXGI_ADAPTER_DESC1 desc;
                memset(&desc, 0, sizeof(desc));
                if (SUCCEEDED(IDXGIAdapter1_GetDesc1(adp, &desc))) {
                    vid = desc.VendorId;
                    did = desc.DeviceId;
                    sw = (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) ? 1u : 0u;
                }
                IDXGIAdapter1_Release(adp);
            }
            com_rel(f4);
        }
        if (SUCCEEDED(VCALL(G5.fac1, 0, PFN_QI)(G5.fac1, &G_IID_DXGIFac5, &f5)) && f5) {
            BOOL tear = FALSE;
            hc1 = IDXGIFactory5_CheckFeatureSupport((IDXGIFactory5 *)f5, DXGI_FEATURE_PRESENT_ALLOW_TEARING, &tear, (a & 1) ? (UINT)sizeof(tear) : 2u);
            hc2 = IDXGIFactory5_CheckFeatureSupport((IDXGIFactory5 *)f5, (DXGI_FEATURE)99, &tear, sizeof(tear));
            com_rel(f5);
        }
        snprintf(v, vn, "dxgi_w:w%08lX,v%04X,d%04X,sw%u,c%08lX/%08lX", H(hw), vid, did, sw, H(hc1), H(hc2));
        break;
    }
    }
}

static void fuzz_dcomp_d3d10_dxgi(void)
{
    const uint64_t seed = 0x960544434D500005ULL;
    HMODULE mdc = LoadLibraryA("dcomp.dll");
    HMODULE md3 = LoadLibraryA("d3d10.dll");
    HMODULE md31 = LoadLibraryA("d3d10_1.dll");
    HMODULE mdx = LoadLibraryA("dxgi.dll");
    int ok = 0;
    memset(&G5, 0, sizeof(G5));
    if (p_RegisterClassExW && p_CreateWindowExW) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = hidden_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SW96DxgiHost";
        p_RegisterClassExW(&wc);
        G5.host = p_CreateWindowExW(0, L"SW96DxgiHost", L"sw96", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, wc.hInstance, NULL);
    }

    LOAD(mdc, DCompositionCreateDevice); LOAD(mdc, DCompositionCreateDevice2);
    LOAD(mdc, DCompositionCreateDevice3); LOAD(mdc, DCompositionCreateSurfaceHandle);
    if (mdc && p_DCompositionCreateDevice2) {
        if (SUCCEEDED(p_DCompositionCreateDevice2(NULL, &G_IID_IDCompDev2, &G5.dc2)) && G5.dc2) {
            for (int i = 0; i < 3; i++) VCALL(G5.dc2, 6, PFN_DC_CreateObj)(G5.dc2, &G5.vis[i]);
            VCALL(G5.dc2, 23, PFN_DC_CreateObj)(G5.dc2, &G5.anim);
        }
        G5.has_dc = 1;
    }

    LOAD(md3, D3D10CreateBlob);
    LOAD(md3, D3D10StateBlockMaskEnableAll); LOAD(md3, D3D10StateBlockMaskDisableAll);
    LOAD(md3, D3D10StateBlockMaskEnableCapture); LOAD(md3, D3D10StateBlockMaskDisableCapture);
    LOAD(md3, D3D10StateBlockMaskUnion); LOAD(md3, D3D10StateBlockMaskIntersect);
    LOAD(md3, D3D10StateBlockMaskDifference); LOAD(md3, D3D10StateBlockMaskGetSetting);
    LOAD(md3, D3D10CreateDevice);
    LOAD(md31, D3D10CreateDevice1);
    if (md3 && p_D3D10StateBlockMaskEnableAll && p_D3D10StateBlockMaskDisableAll &&
        p_D3D10StateBlockMaskEnableCapture && p_D3D10StateBlockMaskDisableCapture &&
        p_D3D10StateBlockMaskUnion && p_D3D10StateBlockMaskIntersect &&
        p_D3D10StateBlockMaskDifference && p_D3D10StateBlockMaskGetSetting) {
        if (p_D3D10CreateDevice) {
            if (FAILED(p_D3D10CreateDevice(NULL, D3D10_DRIVER_TYPE_WARP, NULL, 0, D3D10_SDK_VERSION, &G5.d3d))) {
                p_D3D10CreateDevice(NULL, D3D10_DRIVER_TYPE_NULL, NULL, 0, D3D10_SDK_VERSION, &G5.d3d);
            }
        }
        G5.has_d3d = 1;
    }

    LOAD(mdx, CreateDXGIFactory1); LOAD(mdx, CreateDXGIFactory2);
    if (mdx && p_CreateDXGIFactory1) {
        void *f = NULL;
        if (SUCCEEDED(p_CreateDXGIFactory1(&G_IID_DXGIFac1, &f))) G5.fac1 = (IDXGIFactory1 *)f;
        G5.has_dxgi = 1;
    }

    ok = (G5.has_dc || G5.has_d3d || G5.has_dxgi);
    run_domain("dcomp_d3d10_dxgi", seed, 10, ok, "nodll", g5_step);
    com_clear((void **)&G5.fac1);
    com_clear((void **)&G5.d3d);
    com_clear(&G5.anim);
    for (int i = 0; i < 3; i++) com_clear(&G5.vis[i]);
    com_clear(&G5.dc2);
    if (G5.host && p_DestroyWindow) p_DestroyWindow(G5.host);
    if (p_UnregisterClassW) p_UnregisterClassW(L"SW96DxgiHost", GetModuleHandleW(NULL));
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep96_oracle: 5 stateful WinSQLite3/MSASN1-WinTrust/WEvtAPI-ETW/SetupAPI-CM/DComp-D3D10-DXGI fuzzers x 200 steps = 1000 transitions\n");
    fuzz_winsqlite3_db();
    fuzz_msasn1_wintrust();
    fuzz_wevtapi_etw();
    fuzz_setupapi_inf_cm();
    fuzz_dcomp_d3d10_dxgi();
    fflush(stdout);
    return 0;
}
