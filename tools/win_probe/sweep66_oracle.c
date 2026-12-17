/*
 * sweep66_oracle.c - Sweep Pack 66: FileIO-Advanced/DirWatch/ThreadPool-v2/Crypto-CAPI/COM-Stream Fuzzer #32
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.file_adv   (200 steps): kernel32 + ntdll advanced file I/O in a private temp directory
 *                                   (LockFileEx/UnlockFileEx across 2 handles to one file, always
 *                                   LOCKFILE_FAIL_IMMEDIATELY; SetFilePointerEx/SetEndOfFile/GetFileSizeEx,
 *                                   Read/WriteFile at offsets, GetFileInformationByHandleEx Basic/Standard/
 *                                   Name/Stream/AttributeTag/Id, SetFileInformationByHandle Basic/EndOfFile/
 *                                   Rename, ReplaceFileW, MoveFileExW, NtQueryInformationFile)
 *   2. fuzz.tp_v2      (200 steps): kernel32 threadpool v2 (private pool max/min, cleanup groups, work,
 *                                   one-shot/periodic/cancelled timers, waits, TrySubmitThreadpoolCallback,
 *                                   CallbackMayRunLong, misuse)
 *   3. fuzz.capi_hash  (200 steps): advapi32 CryptoAPI on PROV_RSA_AES/CRYPT_VERIFYCONTEXT (MD5/SHA1/SHA256/
 *                                   SHA512 create/hash/duplicate/get-param, known vectors, CryptDeriveKey AES/
 *                                   RC4, CryptEncrypt/CryptDecrypt round trips, RSA CryptGenKey, PUBLICKEYBLOB/
 *                                   SIMPLEBLOB export/import, misuse, CryptReleaseContext)
 *   4. fuzz.com_git    (200 steps): ole32 + oleaut32 (StdGlobalInterfaceTable Register/Get/Revoke + invalid
 *                                   cookies, CoCreateFreeThreadedMarshaler, CoMarshalInterThreadInterfaceInStream/
 *                                   CoGetInterfaceAndReleaseStream same/other thread, CoGetObjectContext,
 *                                   CoGetApartmentType, CreateErrorInfo/SetErrorInfo/GetErrorInfo, IStream,
 *                                   BSTR + VariantChangeTypeEx)
 *   5. fuzz.nt_str_rtl (200 steps): ntdll Rtl string/path/version/hash helpers (RtlInitUnicodeStringEx,
 *                                   Rtl{Up,Down}caseUnicodeString, RtlCompare/Equal/PrefixUnicodeString,
 *                                   RtlUnicodeStringToInteger/RtlIntegerToUnicodeString, RtlHashUnicodeString,
 *                                   RtlDosPathNameToNtPathName_U_WithStatus, RtlDetermineDosPathNameType_U,
 *                                   RtlVerifyVersionInfo/VerSetConditionMask)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs and the newer kernel32 APIs via GetProcAddress).
 * Every step reseeds from (domain seed, step) and draws all random inputs before any API call. Domain
 * state lives in statics (longjmp-safe). A missing DLL or export logs "noapi" rows so the pack always
 * emits exactly 1,000 rows. Only deterministic fields are logged (never pointers, PIDs, paths, user or
 * host names, volume serials, file IDs, cookies or timestamps); callback counts are logged only after
 * the callbacks were waited for.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357363653574545ULL;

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

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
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

static void emit_gle(const char *key, const char *val, DWORD gle)
{
    char e[16];
    snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
    emit(key, val, e, "-");
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t wfnv(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* Payload bytes come from a private LCG so they never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread (pool/worker threads never jump). */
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

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

typedef struct { USHORT len, cap; WCHAR *buf; } SW_USTR;

/* =========================================================================
 * DOMAIN 1: advanced file I/O in a private temp directory (200 steps)
 * ========================================================================= */
typedef struct { LARGE_INTEGER c, a, w, ch; DWORD attr; } SW_FBASIC;
typedef struct { LARGE_INTEGER alloc, eof; DWORD links; BOOLEAN delpend, dir; } SW_FSTD;
typedef struct { DWORD len; WCHAR name[MAX_PATH + 8]; } SW_FNAME;
typedef struct { DWORD next, namelen; LARGE_INTEGER size, alloc; WCHAR name[64]; } SW_FSTREAM;
typedef struct { DWORD attr, tag; } SW_FATTRTAG;
typedef struct { ULONGLONG vol; BYTE id[16]; } SW_FID;
/* FILE_RENAME_INFO: ReplaceIfExists (BOOLEAN, or DWORD Flags on newer SDKs) is the low byte at offset 0. */
typedef struct { DWORD replace; HANDLE root; DWORD len; WCHAR name[MAX_PATH + 8]; } SW_FRENAME;
typedef struct { union { LONG st; void *p; } u; ULONG_PTR info; } SW_IOSB;

static BOOL (WINAPI *p_GetFileInformationByHandleEx)(HANDLE, int, void *, DWORD);
static BOOL (WINAPI *p_SetFileInformationByHandle)(HANDLE, int, void *, DWORD);
static BOOL (WINAPI *p_ReplaceFileW)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void *, void *);
static BOOL (WINAPI *p_MoveFileExW)(const WCHAR *, const WCHAR *, DWORD);
static BOOL (WINAPI *p_LockFileEx)(HANDLE, DWORD, DWORD, DWORD, DWORD, OVERLAPPED *);
static BOOL (WINAPI *p_UnlockFileEx)(HANDLE, DWORD, DWORD, DWORD, OVERLAPPED *);
static BOOL (WINAPI *p_SetFilePointerEx)(HANDLE, LARGE_INTEGER, LARGE_INTEGER *, DWORD);
static BOOL (WINAPI *p_GetFileSizeEx)(HANDLE, LARGE_INTEGER *);
static LONG (WINAPI *p_NtQueryInformationFile)(HANDLE, SW_IOSB *, void *, ULONG, int);

#define FA_NAMES 5
static const WCHAR *const kFaName[FA_NAMES] = { L"a.dat", L"b.dat", L"c.dat", L"d.dat", L"bak.dat" };

static struct {
    WCHAR dir[MAX_PATH];
    HANDLE h[3];
    struct { int slot; DWORD off, len; } lk[16];
    int nlk;
    int setup;
} S1;

static void fa_path(uint32_t i, WCHAR *out)
{
    _snwprintf(out, MAX_PATH, L"%ls\\%ls", S1.dir, kFaName[i % FA_NAMES]);
    out[MAX_PATH - 1] = 0;
}

static unsigned fa_mask(void)
{
    unsigned m = 0;
    WCHAR p[MAX_PATH];
    for (uint32_t i = 0; i < FA_NAMES; i++) { fa_path(i, p); if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) m |= 1u << i; }
    return m;
}

static HANDLE fa_open(uint32_t name, DWORD disp)
{
    WCHAR p[MAX_PATH];
    fa_path(name, p);
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    return h == INVALID_HANDLE_VALUE ? NULL : h;
}

static BOOL fa_create(uint32_t name, DWORD n, uint32_t seed)
{
    BYTE buf[512];
    DWORD wr = 0;
    HANDLE h = fa_open(name, CREATE_ALWAYS);
    if (!h) return FALSE;
    fill_bytes(buf, n, seed);
    BOOL r = WriteFile(h, buf, n, &wr, NULL);
    CloseHandle(h);
    return r;
}

static void fa_close_slot(int s)
{
    if (S1.h[s]) CloseHandle(S1.h[s]);
    S1.h[s] = NULL;
    /* Closing a handle releases its byte-range locks. */
    for (int i = 0; i < S1.nlk;) { if (S1.lk[i].slot == s) S1.lk[i] = S1.lk[--S1.nlk]; else i++; }
}

static void fa_info(HANDLE h, uint32_t ci, uint32_t sm, char *v, size_t vn, DWORD *gle)
{
    static const int kCls[6] = { 0 /* Basic */, 1 /* Standard */, 2 /* Name */, 7 /* Stream */, 9 /* AttributeTag */, 18 /* Id */ };
    union { SW_FBASIC b; SW_FSTD s; SW_FNAME n; SW_FSTREAM st; SW_FATTRTAG at; SW_FID id; BYTE raw[1024]; } u;
    static const DWORD kSz[6] = { sizeof(SW_FBASIC), sizeof(SW_FSTD), sizeof(SW_FNAME), sizeof(SW_FSTREAM), sizeof(SW_FATTRTAG), sizeof(SW_FID) };
    memset(&u, 0, sizeof(u));
    DWORD sz = sm ? 4u : kSz[ci];
    BOOL r = p_GetFileInformationByHandleEx(h, kCls[ci], &u, sz);
    *gle = r ? 0 : GetLastError();
    if (!r) { snprintf(v, vn, "info:%d:%u:0", kCls[ci], sm); return; }
    switch (ci) {
    case 0: snprintf(v, vn, "info:0:%u:1:%lX", sm, (unsigned long)u.b.attr); break;
    case 1: snprintf(v, vn, "info:1:%u:1:%lld:%lu:%d:%d", sm, (long long)u.s.eof.QuadPart, (unsigned long)u.s.links,
                     u.s.delpend, u.s.dir); break;
    case 2: {
        /* The full name carries the temp path: keep only the last component. */
        DWORD n = u.n.len / sizeof(WCHAR);
        if (n > MAX_PATH) n = MAX_PATH;
        u.n.name[n] = 0;
        WCHAR *last = wcsrchr(u.n.name, L'\\');
        last = last ? last + 1 : u.n.name;
        snprintf(v, vn, "info:2:%u:1:%d:%08X", sm, u.n.name[0] == L'\\', (unsigned)wfnv(last));
    } break;
    case 3: {
        DWORD n = u.st.namelen / sizeof(WCHAR);
        if (n > 63) n = 63;
        u.st.name[n] = 0;
        snprintf(v, vn, "info:7:%u:1:%lu:%08X:%lld", sm, (unsigned long)u.st.next, (unsigned)wfnv(u.st.name),
                 (long long)u.st.size.QuadPart);
    } break;
    case 4: snprintf(v, vn, "info:9:%u:1:%lX:%lX", sm, (unsigned long)u.at.attr, (unsigned long)u.at.tag); break;
    default: {
        int nz = 0;
        for (int i = 0; i < 16; i++) nz |= u.id.id[i] != 0;
        snprintf(v, vn, "info:18:%u:1:%d", sm, nz);
    } break;
    }
}

static void fa_set(HANDLE h, uint32_t var, uint32_t a, uint32_t b, char *v, size_t vn, DWORD *gle)
{
    static const DWORD kAttr[4] = { FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_TEMPORARY };
    const LONGLONG kWhen = 132000000000000000LL; /* fixed FILETIME (2019-04-19) */
    if (var == 0) {
        SW_FBASIC fb, rb;
        memset(&fb, 0, sizeof(fb));
        fb.attr = kAttr[a % 4];
        if (b & 1) fb.w.QuadPart = kWhen;
        BOOL r = p_SetFileInformationByHandle(h, 0, &fb, sizeof(fb));
        *gle = r ? 0 : GetLastError();
        memset(&rb, 0, sizeof(rb));
        BOOL q = p_GetFileInformationByHandleEx(h, 0, &rb, sizeof(rb));
        snprintf(v, vn, "setbasic:%u:%u:%d:%d:%lX:%d", a % 4, b & 1, (int)r, (int)q, (unsigned long)rb.attr,
                 (b & 1) ? rb.w.QuadPart == kWhen : -1);
    } else if (var == 1) {
        LARGE_INTEGER eof, sz;
        eof.QuadPart = (LONGLONG)(a % 600);
        sz.QuadPart = -1;
        BOOL r = p_SetFileInformationByHandle(h, 6 /* FileEndOfFileInfo */, &eof, sizeof(eof));
        *gle = r ? 0 : GetLastError();
        p_GetFileSizeEx(h, &sz);
        snprintf(v, vn, "seteof:%u:%d:%lld", a % 600, (int)r, (long long)sz.QuadPart);
    } else if (var == 2) {
        SW_FRENAME rn;
        memset(&rn, 0, sizeof(rn));
        rn.replace = b & 1;
        fa_path(a % FA_NAMES, rn.name);
        rn.len = (DWORD)(wcslen(rn.name) * sizeof(WCHAR));
        BOOL r = p_SetFileInformationByHandle(h, 3 /* FileRenameInfo */, &rn, sizeof(rn));
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "rename:%u:%u:%d:%X", a % FA_NAMES, b & 1, (int)r, fa_mask());
    } else {
        /* Query-only class and an out-of-range class. */
        BYTE buf[64];
        memset(buf, 0, sizeof(buf));
        BOOL r = p_SetFileInformationByHandle(h, (b & 1) ? 77 : 1 /* FileStandardInfo */, buf, sizeof(buf));
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "setbad:%u:%d", b & 1, (int)r);
    }
}

static int fa_setup(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH - 40, tmp);
    if (!n || n >= MAX_PATH - 40) return 0;
    /* The PID keeps concurrent runs apart; the path is never logged. */
    _snwprintf(S1.dir, MAX_PATH, L"%lssw66fa_%lu", tmp, (unsigned long)GetCurrentProcessId());
    S1.dir[MAX_PATH - 1] = 0;
    if (!CreateDirectoryW(S1.dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return 0;
    fa_create(0, 256, 1);
    fa_create(1, 128, 2);
    S1.h[0] = fa_open(0, OPEN_EXISTING);
    S1.h[1] = fa_open(0, OPEN_EXISTING);
    S1.h[2] = fa_open(1, OPEN_EXISTING);
    return S1.h[0] && S1.h[1] && S1.h[2];
}

static void fa_cleanup(void)
{
    WCHAR p[MAX_PATH];
    for (int s = 0; s < 3; s++) fa_close_slot(s);
    if (!S1.dir[0]) return;
    for (uint32_t i = 0; i < FA_NAMES; i++) {
        fa_path(i, p);
        SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(p);
    }
    RemoveDirectoryW(S1.dir);
}

static void fuzz_file_adv(void)
{
    const uint64_t seed = 0x46494C455F414456ULL;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    LOAD(k32, GetFileInformationByHandleEx); LOAD(k32, SetFileInformationByHandle); LOAD(k32, ReplaceFileW);
    LOAD(k32, MoveFileExW); LOAD(k32, LockFileEx); LOAD(k32, UnlockFileEx); LOAD(k32, SetFilePointerEx);
    LOAD(k32, GetFileSizeEx); LOAD(nt, NtQueryInformationFile);
    int ok = p_GetFileInformationByHandleEx && p_SetFileInformationByHandle && p_ReplaceFileW && p_MoveFileExW &&
             p_LockFileEx && p_UnlockFileEx && p_SetFilePointerEx && p_GetFileSizeEx && p_NtQueryInformationFile;
    memset(&S1, 0, sizeof(S1));
    S1.setup = ok ? fa_setup() : 0; /* in S1: live across the step setjmp */

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        DWORD gle = 0;
        snprintf(k, sizeof(k), "fuzz.file_adv.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok || !S1.setup) { emit(k, "noapi", "0", "-"); continue; }
        int s = (int)(a % 3);
        HANDLE h = S1.h[s];
        if (op == 0) {
            DWORD fl = LOCKFILE_FAIL_IMMEDIATELY | ((b & 1) ? LOCKFILE_EXCLUSIVE_LOCK : 0);
            DWORD off = ((b >> 1) % 8) * 16, len = 1 + c % 48;
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.Offset = off;
            BOOL r = p_LockFileEx(h, fl, 0, len, 0, &ov);
            gle = r ? 0 : GetLastError();
            if (r && S1.nlk < 16) { S1.lk[S1.nlk].slot = s; S1.lk[S1.nlk].off = off; S1.lk[S1.nlk].len = len; S1.nlk++; }
            snprintf(v, sizeof(v), "lock:%d:%d:%lu:%lu:%lX:%d:%d", s, h != NULL, (unsigned long)off, (unsigned long)len,
                     (unsigned long)fl, (int)r, S1.nlk);
        } else if (op == 1) {
            DWORD off = ((b >> 1) % 8) * 16, len = 1 + c % 48;
            int li = -1;
            if ((b & 1) && S1.nlk) { li = (int)(c % (uint32_t)S1.nlk); s = S1.lk[li].slot; h = S1.h[s]; off = S1.lk[li].off; len = S1.lk[li].len; }
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.Offset = off;
            BOOL r = p_UnlockFileEx(h, 0, len, 0, &ov);
            gle = r ? 0 : GetLastError();
            if (r) {
                for (int i = 0; i < S1.nlk; i++)
                    if (S1.lk[i].slot == s && S1.lk[i].off == off && S1.lk[i].len == len) { S1.lk[i] = S1.lk[--S1.nlk]; break; }
            }
            snprintf(v, sizeof(v), "unlock:%d:%d:%lu:%lu:%d:%d", s, li >= 0, (unsigned long)off, (unsigned long)len, (int)r, S1.nlk);
        } else if (op == 2) {
            LARGE_INTEGER d, np;
            d.QuadPart = (LONGLONG)(b % 600) - 100;
            np.QuadPart = -1;
            DWORD m = c % 3;
            BOOL r = p_SetFilePointerEx(h, d, &np, m);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "seek:%d:%lld:%lu:%d:%lld", s, (long long)d.QuadPart, (unsigned long)m, (int)r,
                     r ? (long long)np.QuadPart : -1LL);
        } else if (op == 3) {
            LARGE_INTEGER d, sz;
            d.QuadPart = (LONGLONG)(b % 400);
            sz.QuadPart = -1;
            BOOL r1 = p_SetFilePointerEx(h, d, NULL, FILE_BEGIN);
            BOOL r2 = SetEndOfFile(h);
            gle = r2 ? 0 : GetLastError();
            BOOL r3 = p_GetFileSizeEx(h, &sz);
            snprintf(v, sizeof(v), "seteof:%d:%lld:%d:%d:%d:%lld", s, (long long)d.QuadPart, (int)r1, (int)r2, (int)r3,
                     (long long)sz.QuadPart);
        } else if (op == 4 || op == 5) {
            BYTE buf[64];
            DWORD n = 1 + b % 64, done = 0;
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.Offset = (c % 24) * 12;
            BOOL r;
            if (op == 4) { fill_bytes(buf, n, c); r = WriteFile(h, buf, n, &done, &ov); }
            else { memset(buf, 0, sizeof(buf)); r = ReadFile(h, buf, n, &done, &ov); }
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "%s:%d:%lu:%lu:%d:%lu:%08X", op == 4 ? "write" : "read", s, (unsigned long)ov.Offset,
                     (unsigned long)n, (int)r, (unsigned long)done, op == 5 && r ? (unsigned)fnv(buf, done) : 0u);
        } else if (op == 6 || op == 7) {
            fa_info(h, b % 6, (c % 5) == 0, v, sizeof(v), &gle);
        } else if (op == 8) {
            fa_set(h, b % 4, c, c >> 8, v, sizeof(v), &gle);
        } else if (op == 9) {
            WCHAR p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH];
            uint32_t r1 = b % 4, r2 = (b / 4) % 4, bk = (b / 16) % 2;
            fa_path(r1, p1); fa_path(r2, p2); fa_path(4, p3);
            BOOL r = p_ReplaceFileW(p1, p2, bk ? p3 : NULL, 0, NULL, NULL);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "replace:%u:%u:%u:%d:%X", r1, r2, bk, (int)r, fa_mask());
        } else if (op == 10) {
            WCHAR p1[MAX_PATH], p2[MAX_PATH];
            uint32_t s1 = b % FA_NAMES, s2 = (b / 8) % FA_NAMES, fl = (b / 64) % 2;
            fa_path(s1, p1); fa_path(s2, p2);
            BOOL r = p_MoveFileExW(p1, p2, fl ? MOVEFILE_REPLACE_EXISTING : 0);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "move:%u:%u:%u:%d:%X", s1, s2, fl, (int)r, fa_mask());
        } else if (op == 11) {
            uint32_t name = b % 4;
            SetLastError(0);
            BOOL r = fa_create(name, 1 + c % 300, c);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "create:%u:%u:%d:%X", name, 1 + c % 300, (int)r, fa_mask());
        } else if (op == 12) {
            uint32_t name = b % 4;
            fa_close_slot(s);
            S1.h[s] = fa_open(name, OPEN_EXISTING);
            gle = S1.h[s] ? 0 : GetLastError();
            snprintf(v, sizeof(v), "reopen:%d:%u:%d", s, name, S1.h[s] != NULL);
        } else if (op == 13) {
            static const int kCls[4] = { 14 /* Position */, 5 /* Standard */, 20 /* EndOfFile: set-only */, 9 /* Name */ };
            uint32_t ci = b % 4, hv = (c % 4 == 0) ? 1 + (c / 4) % 2 : 0;
            HANDLE qh = hv == 0 ? h : hv == 1 ? NULL : GetCurrentProcess();
            SW_IOSB io;
            union { LARGE_INTEGER pos; SW_FSTD s; BYTE raw[600]; } u;
            memset(&io, 0, sizeof(io));
            memset(&u, 0, sizeof(u));
            ULONG sz = ci == 0 ? 8u : ci == 1 ? (ULONG)sizeof(SW_FSTD) : ci == 2 ? 8u : (ULONG)sizeof(u);
            LONG st = p_NtQueryInformationFile(qh, &io, &u, sz, kCls[ci]);
            long long val = st ? -1 : ci == 0 ? (long long)u.pos.QuadPart : ci == 1 ? (long long)u.s.eof.QuadPart : (long long)io.info;
            snprintf(v, sizeof(v), "ntqif:%d:%u:%u:%08lX:%lld", s, kCls[ci], hv, (unsigned long)st, ci == 3 ? (long long)(st == 0) : val);
        } else {
            uint32_t var = b % 5;
            BOOL r;
            if (var == 0) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                r = p_LockFileEx((HANDLE)(ULONG_PTR)0xDEAD0u, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov);
            } else if (var == 1) {
                BYTE buf[64];
                r = p_GetFileInformationByHandleEx(h, 99, buf, sizeof(buf));
            } else if (var == 2) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.Offset = 4000;
                r = p_UnlockFileEx(h, 0, 3, 0, &ov);
            } else if (var == 3) {
                WCHAR p1[MAX_PATH], p2[MAX_PATH];
                _snwprintf(p1, MAX_PATH, L"%ls\\nonexistent.dat", S1.dir);
                p1[MAX_PATH - 1] = 0;
                fa_path(1, p2);
                r = p_ReplaceFileW(p1, p2, NULL, 0, NULL, NULL);
            } else {
                WCHAR p1[MAX_PATH];
                fa_path(c % FA_NAMES, p1);
                r = p_MoveFileExW(p1, p1, 0);
            }
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "misuse:%u:%d:%X", var, (int)r, fa_mask());
        }
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    fa_cleanup();
}

/* =========================================================================
 * DOMAIN 2: threadpool v2 (200 steps)
 * ========================================================================= */
static PTP_POOL (WINAPI *p_CreateThreadpool)(void *);
static void (WINAPI *p_CloseThreadpool)(PTP_POOL);
static void (WINAPI *p_SetThreadpoolThreadMaximum)(PTP_POOL, DWORD);
static BOOL (WINAPI *p_SetThreadpoolThreadMinimum)(PTP_POOL, DWORD);
static PTP_CLEANUP_GROUP (WINAPI *p_CreateThreadpoolCleanupGroup)(void);
static void (WINAPI *p_CloseThreadpoolCleanupGroupMembers)(PTP_CLEANUP_GROUP, BOOL, void *);
static void (WINAPI *p_CloseThreadpoolCleanupGroup)(PTP_CLEANUP_GROUP);
static PTP_WORK (WINAPI *p_CreateThreadpoolWork)(PTP_WORK_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
static void (WINAPI *p_SubmitThreadpoolWork)(PTP_WORK);
static void (WINAPI *p_WaitForThreadpoolWorkCallbacks)(PTP_WORK, BOOL);
static void (WINAPI *p_CloseThreadpoolWork)(PTP_WORK);
static PTP_TIMER (WINAPI *p_CreateThreadpoolTimer)(PTP_TIMER_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
static void (WINAPI *p_SetThreadpoolTimer)(PTP_TIMER, FILETIME *, DWORD, DWORD);
static BOOL (WINAPI *p_IsThreadpoolTimerSet)(PTP_TIMER);
static void (WINAPI *p_WaitForThreadpoolTimerCallbacks)(PTP_TIMER, BOOL);
static void (WINAPI *p_CloseThreadpoolTimer)(PTP_TIMER);
static PTP_WAIT (WINAPI *p_CreateThreadpoolWait)(PTP_WAIT_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
static void (WINAPI *p_SetThreadpoolWait)(PTP_WAIT, HANDLE, FILETIME *);
static void (WINAPI *p_WaitForThreadpoolWaitCallbacks)(PTP_WAIT, BOOL);
static void (WINAPI *p_CloseThreadpoolWait)(PTP_WAIT);
static BOOL (WINAPI *p_TrySubmitThreadpoolCallback)(PTP_SIMPLE_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
static BOOL (WINAPI *p_CallbackMayRunLong)(PTP_CALLBACK_INSTANCE);

static volatile LONG g_tp_hits, g_tp_mrl, g_tp_wres;
static HANDLE g_tp_ev, g_tp_obj;

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE i, PVOID c, PTP_WORK w)
{
    (void)i; (void)c; (void)w;
    InterlockedIncrement(&g_tp_hits);
}

static VOID CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE i, PVOID c, PTP_TIMER t)
{
    (void)i; (void)c; (void)t;
    InterlockedIncrement(&g_tp_hits);
    SetEvent(g_tp_ev);
}

static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE i, PVOID c, PTP_WAIT w, TP_WAIT_RESULT r)
{
    (void)i; (void)c; (void)w;
    InterlockedExchange(&g_tp_wres, (LONG)r);
    InterlockedIncrement(&g_tp_hits);
    SetEvent(g_tp_ev);
}

static VOID CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE i, PVOID c)
{
    (void)c;
    InterlockedExchange(&g_tp_mrl, p_CallbackMayRunLong(i) ? 1 : 0);
    InterlockedIncrement(&g_tp_hits);
    SetEvent(g_tp_ev);
}

static struct {
    PTP_POOL pool;
    PTP_CLEANUP_GROUP cg;
    TP_CALLBACK_ENVIRON env, env_cg;
    PTP_WORK work;
    PTP_TIMER timer;
    PTP_WAIT wait;
    DWORD tmax, tmin;
    int setup;
} S2;

static void tp_rel(FILETIME *ft, LONGLONG hundred_ns)
{
    ULARGE_INTEGER u;
    u.QuadPart = (ULONGLONG)(-hundred_ns);
    ft->dwLowDateTime = u.LowPart;
    ft->dwHighDateTime = u.HighPart;
}

static void tp_objects_close(void)
{
    if (S2.work) { p_WaitForThreadpoolWorkCallbacks(S2.work, TRUE); p_CloseThreadpoolWork(S2.work); }
    if (S2.timer) { p_SetThreadpoolTimer(S2.timer, NULL, 0, 0); p_WaitForThreadpoolTimerCallbacks(S2.timer, TRUE); p_CloseThreadpoolTimer(S2.timer); }
    if (S2.wait) { p_SetThreadpoolWait(S2.wait, NULL, NULL); p_WaitForThreadpoolWaitCallbacks(S2.wait, TRUE); p_CloseThreadpoolWait(S2.wait); }
    S2.work = NULL; S2.timer = NULL; S2.wait = NULL;
}

static int tp_pool_new(void)
{
    tp_objects_close();
    if (S2.cg) { p_CloseThreadpoolCleanupGroupMembers(S2.cg, FALSE, NULL); p_CloseThreadpoolCleanupGroup(S2.cg); S2.cg = NULL; }
    if (S2.pool) p_CloseThreadpool(S2.pool);
    S2.pool = p_CreateThreadpool(NULL);
    if (!S2.pool) return 0;
    S2.tmax = 2; S2.tmin = 1;
    p_SetThreadpoolThreadMaximum(S2.pool, S2.tmax);
    p_SetThreadpoolThreadMinimum(S2.pool, S2.tmin);
    S2.cg = p_CreateThreadpoolCleanupGroup();
    InitializeThreadpoolEnvironment(&S2.env);
    SetThreadpoolCallbackPool(&S2.env, S2.pool);
    InitializeThreadpoolEnvironment(&S2.env_cg);
    SetThreadpoolCallbackPool(&S2.env_cg, S2.pool);
    SetThreadpoolCallbackCleanupGroup(&S2.env_cg, S2.cg, NULL);
    S2.work = p_CreateThreadpoolWork(tp_work_cb, NULL, &S2.env);
    S2.timer = p_CreateThreadpoolTimer(tp_timer_cb, NULL, &S2.env);
    S2.wait = p_CreateThreadpoolWait(tp_wait_cb, NULL, &S2.env);
    return S2.cg && S2.work && S2.timer && S2.wait;
}

static void fuzz_tp_v2(void)
{
    const uint64_t seed = 0x54505F56325F5357ULL;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    LOAD(k32, CreateThreadpool); LOAD(k32, CloseThreadpool); LOAD(k32, SetThreadpoolThreadMaximum);
    LOAD(k32, SetThreadpoolThreadMinimum); LOAD(k32, CreateThreadpoolCleanupGroup);
    LOAD(k32, CloseThreadpoolCleanupGroupMembers); LOAD(k32, CloseThreadpoolCleanupGroup); LOAD(k32, CreateThreadpoolWork);
    LOAD(k32, SubmitThreadpoolWork); LOAD(k32, WaitForThreadpoolWorkCallbacks); LOAD(k32, CloseThreadpoolWork);
    LOAD(k32, CreateThreadpoolTimer); LOAD(k32, SetThreadpoolTimer); LOAD(k32, IsThreadpoolTimerSet);
    LOAD(k32, WaitForThreadpoolTimerCallbacks); LOAD(k32, CloseThreadpoolTimer); LOAD(k32, CreateThreadpoolWait);
    LOAD(k32, SetThreadpoolWait); LOAD(k32, WaitForThreadpoolWaitCallbacks); LOAD(k32, CloseThreadpoolWait);
    LOAD(k32, TrySubmitThreadpoolCallback); LOAD(k32, CallbackMayRunLong);
    int ok = p_CreateThreadpool && p_CloseThreadpool && p_SetThreadpoolThreadMaximum && p_SetThreadpoolThreadMinimum &&
             p_CreateThreadpoolCleanupGroup && p_CloseThreadpoolCleanupGroupMembers && p_CloseThreadpoolCleanupGroup &&
             p_CreateThreadpoolWork && p_SubmitThreadpoolWork && p_WaitForThreadpoolWorkCallbacks && p_CloseThreadpoolWork &&
             p_CreateThreadpoolTimer && p_SetThreadpoolTimer && p_IsThreadpoolTimerSet && p_WaitForThreadpoolTimerCallbacks &&
             p_CloseThreadpoolTimer && p_CreateThreadpoolWait && p_SetThreadpoolWait && p_WaitForThreadpoolWaitCallbacks &&
             p_CloseThreadpoolWait && p_TrySubmitThreadpoolCallback && p_CallbackMayRunLong;
    memset(&S2, 0, sizeof(S2));
    g_tp_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_tp_obj = CreateEventW(NULL, FALSE, FALSE, NULL);
    S2.setup = ok && g_tp_ev && g_tp_obj ? tp_pool_new() : 0;

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        DWORD gle = 0;
        snprintf(k, sizeof(k), "fuzz.tp_v2.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536);
        STEP_TRY
        if (!ok || !S2.setup) { emit(k, "noapi", "0", "-"); continue; }
        InterlockedExchange(&g_tp_hits, 0);
        ResetEvent(g_tp_ev);
        if (op == 0) {
            static const DWORD kMax[3] = { 1, 2, 4 }, kMin[3] = { 0, 1, 2 };
            DWORD mx = kMax[a % 3], mn = kMin[b % 3];
            if (mn > mx) mn = mx; /* min > max is unspecified: keep the pool usable */
            p_SetThreadpoolThreadMaximum(S2.pool, mx);
            BOOL r = p_SetThreadpoolThreadMinimum(S2.pool, mn);
            gle = r ? 0 : GetLastError();
            S2.tmax = mx;
            if (r) S2.tmin = mn;
            snprintf(v, sizeof(v), "limits:%lu:%lu:%d", (unsigned long)mx, (unsigned long)mn, (int)r);
        } else if (op == 1 || op == 2) {
            DWORD n = 1 + a % 4;
            int cancel = op == 2;
            for (DWORD i = 0; i < n; i++) p_SubmitThreadpoolWork(S2.work);
            p_WaitForThreadpoolWorkCallbacks(S2.work, cancel);
            LONG hits = g_tp_hits;
            /* With cancellation only the bound is deterministic. */
            if (cancel) snprintf(v, sizeof(v), "work_cancel:%lu:%d", (unsigned long)n, hits >= 0 && hits <= (LONG)n);
            else snprintf(v, sizeof(v), "work:%lu:%ld", (unsigned long)n, (long)hits);
        } else if (op == 3) {
            uint32_t e = a % 2;
            p_WaitForThreadpoolWorkCallbacks(S2.work, TRUE);
            p_CloseThreadpoolWork(S2.work);
            S2.work = p_CreateThreadpoolWork(tp_work_cb, NULL, e ? NULL : &S2.env);
            gle = S2.work ? 0 : GetLastError();
            if (S2.work) { p_SubmitThreadpoolWork(S2.work); p_WaitForThreadpoolWorkCallbacks(S2.work, FALSE); }
            snprintf(v, sizeof(v), "work_new:%u:%d:%ld", e, S2.work != NULL, (long)g_tp_hits);
            if (!S2.work) S2.setup = 0;
        } else if (op == 4) {
            FILETIME due;
            tp_rel(&due, (LONGLONG)(1 + a % 3) * 100000);
            p_SetThreadpoolTimer(S2.timer, &due, 0, 0);
            BOOL s1 = p_IsThreadpoolTimerSet(S2.timer);
            DWORD w = WaitForSingleObject(g_tp_ev, 3000);
            p_WaitForThreadpoolTimerCallbacks(S2.timer, FALSE);
            p_SetThreadpoolTimer(S2.timer, NULL, 0, 0);
            BOOL s2 = p_IsThreadpoolTimerSet(S2.timer);
            snprintf(v, sizeof(v), "timer:%u:%d:%lu:%ld:%d", a % 3, (int)s1, (unsigned long)w, (long)g_tp_hits, (int)s2);
        } else if (op == 5) {
            FILETIME due;
            tp_rel(&due, 100000000LL); /* 10 s: never reached */
            p_SetThreadpoolTimer(S2.timer, &due, (a & 1) ? 50 : 0, 0);
            BOOL s1 = p_IsThreadpoolTimerSet(S2.timer);
            p_SetThreadpoolTimer(S2.timer, NULL, 0, 0);
            BOOL s2 = p_IsThreadpoolTimerSet(S2.timer);
            p_WaitForThreadpoolTimerCallbacks(S2.timer, TRUE);
            snprintf(v, sizeof(v), "timer_cancel:%u:%d:%d:%ld", a & 1, (int)s1, (int)s2, (long)g_tp_hits);
        } else if (op == 6) {
            FILETIME due;
            tp_rel(&due, 50000);
            p_SetThreadpoolTimer(S2.timer, &due, 5, 0);
            int reached = 1;
            while (g_tp_hits < 3) if (WaitForSingleObject(g_tp_ev, 3000) != WAIT_OBJECT_0) { reached = 0; break; }
            p_SetThreadpoolTimer(S2.timer, NULL, 0, 0);
            p_WaitForThreadpoolTimerCallbacks(S2.timer, TRUE);
            snprintf(v, sizeof(v), "timer_periodic:%d:%d", reached, (int)p_IsThreadpoolTimerSet(S2.timer));
        } else if (op == 7) {
            uint32_t var = a % 3;
            FILETIME to;
            tp_rel(&to, 100000);
            InterlockedExchange(&g_tp_wres, -1);
            ResetEvent(g_tp_obj);
            p_SetThreadpoolWait(S2.wait, g_tp_obj, var == 1 ? &to : NULL);
            DWORD w = WAIT_TIMEOUT;
            if (var == 0) SetEvent(g_tp_obj);
            if (var < 2) w = WaitForSingleObject(g_tp_ev, 3000);
            else p_SetThreadpoolWait(S2.wait, NULL, NULL);
            p_WaitForThreadpoolWaitCallbacks(S2.wait, var == 2);
            snprintf(v, sizeof(v), "wait:%u:%lu:%ld:%lX", var, (unsigned long)w, (long)g_tp_hits, (unsigned long)g_tp_wres);
        } else if (op == 8) {
            uint32_t e = a % 2;
            InterlockedExchange(&g_tp_mrl, -1);
            BOOL r = p_TrySubmitThreadpoolCallback(tp_simple_cb, NULL, e ? NULL : &S2.env);
            gle = r ? 0 : GetLastError();
            DWORD w = r ? WaitForSingleObject(g_tp_ev, 3000) : WAIT_FAILED;
            /* CallbackMayRunLong is FALSE when the pool can add no thread: only pin it for max == 1. */
            int mrl = (!e && S2.tmax == 1 && w == WAIT_OBJECT_0) ? (int)g_tp_mrl : -2;
            snprintf(v, sizeof(v), "simple:%u:%d:%lu:%d", e, (int)r, (unsigned long)w, mrl);
        } else if (op == 9) {
            DWORD n = 1 + a % 3;
            int cancel = (int)(b & 1);
            DWORD made = 0;
            for (DWORD i = 0; i < n; i++) {
                PTP_WORK w = p_CreateThreadpoolWork(tp_work_cb, NULL, &S2.env_cg);
                if (w) { made++; p_SubmitThreadpoolWork(w); p_SubmitThreadpoolWork(w); }
            }
            /* Members are released by the group: no CloseThreadpoolWork on them. */
            p_CloseThreadpoolCleanupGroupMembers(S2.cg, cancel, NULL);
            LONG hits = g_tp_hits;
            if (cancel) snprintf(v, sizeof(v), "cg_cancel:%lu:%lu:%d", (unsigned long)n, (unsigned long)made, hits <= (LONG)(2 * made));
            else snprintf(v, sizeof(v), "cg:%lu:%lu:%ld", (unsigned long)n, (unsigned long)made, (long)hits);
        } else if (op == 10 || op == 11) {
            uint32_t var = a % 4;
            if (var == 0) {
                SetLastError(0);
                PTP_POOL pl = p_CreateThreadpool((void *)(ULONG_PTR)1);
                gle = pl ? 0 : GetLastError();
                if (pl) p_CloseThreadpool(pl);
                snprintf(v, sizeof(v), "bad_pool:%d", pl != NULL);
            } else if (var == 1) {
                PTP_TIMER t = p_CreateThreadpoolTimer(tp_timer_cb, NULL, &S2.env);
                BOOL s1 = t ? p_IsThreadpoolTimerSet(t) : -1;
                if (t) { p_SetThreadpoolTimer(t, NULL, 0, 0); p_WaitForThreadpoolTimerCallbacks(t, TRUE); p_CloseThreadpoolTimer(t); }
                snprintf(v, sizeof(v), "fresh_timer:%d:%d", t != NULL, (int)s1);
            } else if (var == 2) {
                PTP_WORK w = p_CreateThreadpoolWork(tp_work_cb, NULL, &S2.env);
                if (w) { p_WaitForThreadpoolWorkCallbacks(w, FALSE); p_CloseThreadpoolWork(w); }
                snprintf(v, sizeof(v), "idle_work:%d:%ld", w != NULL, (long)g_tp_hits);
            } else {
                PTP_CLEANUP_GROUP cg = p_CreateThreadpoolCleanupGroup();
                if (cg) { p_CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL); p_CloseThreadpoolCleanupGroup(cg); }
                snprintf(v, sizeof(v), "empty_cg:%d", cg != NULL);
            }
        } else {
            S2.setup = tp_pool_new();
            snprintf(v, sizeof(v), "pool_new:%d", S2.setup);
        }
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    if (ok) {
        tp_objects_close();
        if (S2.cg) { p_CloseThreadpoolCleanupGroupMembers(S2.cg, FALSE, NULL); p_CloseThreadpoolCleanupGroup(S2.cg); }
        if (S2.pool) p_CloseThreadpool(S2.pool);
    }
    if (g_tp_ev) CloseHandle(g_tp_ev);
    if (g_tp_obj) CloseHandle(g_tp_obj);
}

/* =========================================================================
 * DOMAIN 3: legacy CryptoAPI (advapi32.dll) (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_CryptAcquireContextW)(HCRYPTPROV *, const WCHAR *, const WCHAR *, DWORD, DWORD);
static BOOL (WINAPI *p_CryptReleaseContext)(HCRYPTPROV, DWORD);
static BOOL (WINAPI *p_CryptCreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
static BOOL (WINAPI *p_CryptHashData)(HCRYPTHASH, const BYTE *, DWORD, DWORD);
static BOOL (WINAPI *p_CryptDuplicateHash)(HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
static BOOL (WINAPI *p_CryptGetHashParam)(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CryptDestroyHash)(HCRYPTHASH);
static BOOL (WINAPI *p_CryptDeriveKey)(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CryptEncrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CryptDecrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CryptGenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CryptExportKey)(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CryptImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CryptDestroyKey)(HCRYPTKEY);

static const ALG_ID kHashAlg[5] = { CALG_MD5, CALG_SHA1, CALG_SHA_256, CALG_SHA_512, 0x1234 };
static const ALG_ID kKeyAlg[5] = { CALG_AES_128, CALG_AES_256, CALG_AES_192, CALG_RC4, 0x6666 };

static struct { HCRYPTPROV prov; HCRYPTHASH h[3]; HCRYPTKEY key[2], rsa, pub; } S3;

static void capi_drop(void)
{
    for (int i = 0; i < 3; i++) { if (S3.h[i]) p_CryptDestroyHash(S3.h[i]); S3.h[i] = 0; }
    for (int i = 0; i < 2; i++) { if (S3.key[i]) p_CryptDestroyKey(S3.key[i]); S3.key[i] = 0; }
    if (S3.rsa) p_CryptDestroyKey(S3.rsa);
    if (S3.pub) p_CryptDestroyKey(S3.pub);
    S3.rsa = S3.pub = 0;
}

/* Acquires the provider and seeds MD5/SHA-256/SHA-1 hash slots plus two exportable AES keys, so the
 * random operations start from live objects. */
static BOOL capi_acquire(void)
{
    static const ALG_ID kInitAlg[3] = { CALG_MD5, CALG_SHA_256, CALG_SHA1 };
    S3.prov = 0;
    if (!p_CryptAcquireContextW(&S3.prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) { S3.prov = 0; return FALSE; }
    for (int i = 0; i < 3; i++) {
        if (!p_CryptCreateHash(S3.prov, kInitAlg[i], 0, 0, &S3.h[i])) { S3.h[i] = 0; continue; }
        p_CryptHashData(S3.h[i], (const BYTE *)"sweep66 key material", 20, 0);
    }
    for (int i = 0; i < 2; i++) {
        HCRYPTHASH d = 0;
        if (!S3.h[i] || !p_CryptDuplicateHash(S3.h[i], NULL, 0, &d)) continue;
        if (!p_CryptDeriveKey(S3.prov, i ? CALG_AES_256 : CALG_AES_128, d, CRYPT_EXPORTABLE, &S3.key[i])) S3.key[i] = 0;
        p_CryptDestroyHash(d);
    }
    return TRUE;
}

/* Encrypts n payload bytes with key; returns BOOL, fills ciphertext + length. */
static BOOL capi_enc(HCRYPTKEY key, uint32_t seed, DWORD n, BYTE *buf, DWORD *len)
{
    fill_bytes(buf, n, seed);
    *len = n;
    return p_CryptEncrypt(key, 0, TRUE, 0, buf, len, 96);
}

static void fuzz_capi_hash(void)
{
    const uint64_t seed = 0x434150495F485348ULL;
    HMODULE ad = LoadLibraryA("advapi32.dll");
    LOAD(ad, CryptAcquireContextW); LOAD(ad, CryptReleaseContext); LOAD(ad, CryptCreateHash); LOAD(ad, CryptHashData);
    LOAD(ad, CryptDuplicateHash); LOAD(ad, CryptGetHashParam); LOAD(ad, CryptDestroyHash); LOAD(ad, CryptDeriveKey);
    LOAD(ad, CryptEncrypt); LOAD(ad, CryptDecrypt); LOAD(ad, CryptGenKey); LOAD(ad, CryptExportKey);
    LOAD(ad, CryptImportKey); LOAD(ad, CryptDestroyKey);
    int ok = p_CryptAcquireContextW && p_CryptReleaseContext && p_CryptCreateHash && p_CryptHashData &&
             p_CryptDuplicateHash && p_CryptGetHashParam && p_CryptDestroyHash && p_CryptDeriveKey && p_CryptEncrypt &&
             p_CryptDecrypt && p_CryptGenKey && p_CryptExportKey && p_CryptImportKey && p_CryptDestroyKey;
    memset(&S3, 0, sizeof(S3));
    if (ok) capi_acquire();

    for (int step = 0; step < 200; step++) {
        char k[40], v[220];
        DWORD gle = 0;
        snprintf(k, sizeof(k), "fuzz.capi_hash.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        uint32_t hs = a % 3, ks = (a / 3) % 2;
        if (op == 0) {
            uint32_t ai = b % 5;
            if (S3.h[hs]) p_CryptDestroyHash(S3.h[hs]);
            S3.h[hs] = 0;
            BOOL r = p_CryptCreateHash(S3.prov, kHashAlg[ai], 0, 0, &S3.h[hs]);
            gle = r ? 0 : GetLastError();
            if (!r) S3.h[hs] = 0;
            snprintf(v, sizeof(v), "create:%u:%lX:%d", hs, (unsigned long)kHashAlg[ai], (int)r);
        } else if (op == 1) {
            BYTE buf[64];
            DWORD n = b % 65;
            fill_bytes(buf, n, c);
            BOOL r = p_CryptHashData(S3.h[hs], buf, n, 0);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "data:%u:%d:%lu:%d", hs, S3.h[hs] != 0, (unsigned long)n, (int)r);
        } else if (op == 2) {
            uint32_t mode = b % 3;
            BYTE buf[64];
            DWORD len = mode == 0 ? 0 : mode == 1 ? 4 : 64;
            memset(buf, 0, sizeof(buf));
            BOOL r = p_CryptGetHashParam(S3.h[hs], HP_HASHVAL, mode ? buf : NULL, &len, 0);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "hashval:%u:%u:%d:%lu:%08X", hs, mode, (int)r, (unsigned long)len,
                     r && mode ? (unsigned)fnv(buf, len) : 0u);
        } else if (op == 3) {
            static const DWORD kP[3] = { HP_ALGID, HP_HASHSIZE, 99 };
            DWORD pv = 0, len = sizeof(pv), pi = b % 3;
            BOOL r = p_CryptGetHashParam(S3.h[hs], kP[pi], (BYTE *)&pv, &len, 0);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "param:%u:%lu:%d:%lX", hs, (unsigned long)kP[pi], (int)r, r ? (unsigned long)pv : 0ul);
        } else if (op == 4) {
            uint32_t dst = b % 3;
            HCRYPTHASH d = 0;
            BOOL r = p_CryptDuplicateHash(S3.h[hs], NULL, 0, &d);
            gle = r ? 0 : GetLastError();
            if (r && dst != hs) { if (S3.h[dst]) p_CryptDestroyHash(S3.h[dst]); S3.h[dst] = d; }
            else if (r) p_CryptDestroyHash(d);
            snprintf(v, sizeof(v), "dup:%u:%u:%d", hs, dst, (int)r);
        } else if (op == 5) {
            BOOL r = p_CryptDestroyHash(S3.h[hs]);
            gle = r ? 0 : GetLastError();
            S3.h[hs] = 0;
            snprintf(v, sizeof(v), "destroy:%u:%d", hs, (int)r);
        } else if (op == 6) {
            static const DWORD kFl[4] = { CRYPT_EXPORTABLE, 0, (128u << 16) | CRYPT_EXPORTABLE, 256u << 16 };
            uint32_t ai = b % 5, fi = c % 4;
            if (S3.key[ks]) p_CryptDestroyKey(S3.key[ks]);
            S3.key[ks] = 0;
            BOOL r = p_CryptDeriveKey(S3.prov, kKeyAlg[ai], S3.h[hs], kFl[fi], &S3.key[ks]);
            gle = r ? 0 : GetLastError();
            if (!r) S3.key[ks] = 0;
            snprintf(v, sizeof(v), "derive:%u:%u:%lX:%lX:%d", ks, hs, (unsigned long)kKeyAlg[ai], (unsigned long)kFl[fi], (int)r);
        } else if (op == 7 || op == 8) {
            uint32_t mode = b % 4;
            DWORD n = c % 41, len = 0;
            BYTE buf[96], plain[96];
            fill_bytes(plain, n, c);
            BOOL r, r2 = FALSE;
            if (mode == 0) {
                len = n;
                r = p_CryptEncrypt(S3.key[ks], 0, TRUE, 0, NULL, &len, 0);
                gle = r ? 0 : GetLastError();
                snprintf(v, sizeof(v), "encsize:%u:%lu:%d:%lu", ks, (unsigned long)n, (int)r, (unsigned long)len);
            } else if (mode == 1) {
                /* Buffer exactly as large as the plaintext: block ciphers need room for padding. */
                memcpy(buf, plain, n);
                len = n;
                r = p_CryptEncrypt(S3.key[ks], 0, TRUE, 0, buf, &len, n);
                gle = r ? 0 : GetLastError();
                snprintf(v, sizeof(v), "enctight:%u:%lu:%d:%lu", ks, (unsigned long)n, (int)r, (unsigned long)len);
            } else {
                r = capi_enc(S3.key[ks], c, n, buf, &len);
                gle = r ? 0 : GetLastError();
                uint32_t hct = r ? fnv(buf, len) : 0;
                DWORD dl = len;
                if (r) r2 = p_CryptDecrypt(S3.key[ks], 0, TRUE, 0, buf, &dl);
                if (r && !r2) gle = GetLastError();
                snprintf(v, sizeof(v), "roundtrip:%u:%lu:%d:%lu:%08X:%d:%d", ks, (unsigned long)n, (int)r, (unsigned long)len,
                         (unsigned)hct, (int)r2, r2 && dl == n && !memcmp(buf, plain, n));
            }
        } else if (op == 9) {
            /* Known vectors: H("abc"). */
            uint32_t ai = b % 4;
            HCRYPTHASH h = 0;
            BYTE out[64];
            DWORD len = sizeof(out);
            BOOL r = p_CryptCreateHash(S3.prov, kHashAlg[ai], 0, 0, &h);
            if (r) r = p_CryptHashData(h, (const BYTE *)"abc", 3, 0);
            if (r) r = p_CryptGetHashParam(h, HP_HASHVAL, out, &len, 0);
            gle = r ? 0 : GetLastError();
            if (h) p_CryptDestroyHash(h);
            snprintf(v, sizeof(v), "vector:%lX:%d:%lu:%02X%02X%02X%02X%02X%02X%02X%02X", (unsigned long)kHashAlg[ai], (int)r,
                     (unsigned long)(r ? len : 0), r ? out[0] : 0, r ? out[1] : 0, r ? out[2] : 0, r ? out[3] : 0,
                     r ? out[4] : 0, r ? out[5] : 0, r ? out[6] : 0, r ? out[7] : 0);
        } else if (op == 10) {
            /* RSA key material is random: log only blob sizes and header fields. */
            if (!S3.rsa || b % 4 == 0) {
                if (S3.pub) p_CryptDestroyKey(S3.pub);
                if (S3.rsa) p_CryptDestroyKey(S3.rsa);
                S3.rsa = S3.pub = 0;
                if (!p_CryptGenKey(S3.prov, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &S3.rsa)) S3.rsa = 0;
            }
            BYTE blob[512];
            DWORD len = 0;
            BOOL r1 = p_CryptExportKey(S3.rsa, 0, PUBLICKEYBLOB, 0, NULL, &len);
            DWORD need = len;
            len = sizeof(blob);
            BOOL r2 = r1 && p_CryptExportKey(S3.rsa, 0, PUBLICKEYBLOB, 0, blob, &len);
            gle = r2 ? 0 : GetLastError();
            BLOBHEADER bh;
            RSAPUBKEY rk;
            memset(&bh, 0, sizeof(bh));
            memset(&rk, 0, sizeof(rk));
            if (r2 && len >= sizeof(bh) + sizeof(rk)) { memcpy(&bh, blob, sizeof(bh)); memcpy(&rk, blob + sizeof(bh), sizeof(rk)); }
            BOOL r3 = FALSE;
            if (r2) {
                if (S3.pub) p_CryptDestroyKey(S3.pub);
                S3.pub = 0;
                r3 = p_CryptImportKey(S3.prov, blob, len, 0, 0, &S3.pub);
                if (!r3) S3.pub = 0;
            }
            snprintf(v, sizeof(v), "rsa:%d:%d:%lu:%d:%lu:%u:%u:%lX:%08lX:%lu:%lu:%d", S3.rsa != 0, (int)r1, (unsigned long)need,
                     (int)r2, (unsigned long)len, bh.bType, bh.bVersion, (unsigned long)bh.aiKeyAlg, (unsigned long)rk.magic,
                     (unsigned long)rk.bitlen, (unsigned long)rk.pubexp, (int)r3);
        } else if (op == 11) {
            /* SIMPLEBLOB wrap with the public half, unwrap with the private key, compare ciphertexts. */
            BYTE blob[512], c1[96], c2[96];
            DWORD len = sizeof(blob), l1 = 0, l2 = 0;
            HCRYPTKEY wrap = (b & 1) ? S3.pub : S3.rsa, imp = 0;
            BOOL r1 = p_CryptExportKey(S3.key[ks], wrap, SIMPLEBLOB, 0, blob, &len);
            gle = r1 ? 0 : GetLastError();
            BOOL r2 = r1 && p_CryptImportKey(S3.prov, blob, len, S3.rsa, 0, &imp);
            if (r1 && !r2) gle = GetLastError();
            int same = -1;
            if (r2) {
                BOOL e1 = capi_enc(S3.key[ks], c, 16 + c % 20, c1, &l1), e2 = capi_enc(imp, c, 16 + c % 20, c2, &l2);
                same = e1 && e2 && l1 == l2 && !memcmp(c1, c2, l1);
                p_CryptDestroyKey(imp);
            }
            snprintf(v, sizeof(v), "simpleblob:%u:%u:%d:%d:%lu:%d:%d", ks, b & 1, S3.key[ks] != 0, (int)r1,
                     r1 ? (unsigned long)len : 0ul, (int)r2, same);
        } else if (op == 12) {
            uint32_t var = b % 7;
            BOOL r;
            BYTE buf[96];
            DWORD len;
            if (var == 0) { HCRYPTPROV p2 = 0; r = p_CryptAcquireContextW(&p2, NULL, NULL, 999, CRYPT_VERIFYCONTEXT); if (r) p_CryptReleaseContext(p2, 0); }
            else if (var == 1) { HCRYPTHASH h = 0; r = p_CryptCreateHash(0, CALG_MD5, 0, 0, &h); if (r) p_CryptDestroyHash(h); }
            else if (var == 2) { r = p_CryptHashData(0, (const BYTE *)"x", 1, 0); }
            else if (var == 3) { fill_bytes(buf, 5, c); len = 5; r = p_CryptEncrypt(S3.key[ks], 0, FALSE, 0, buf, &len, sizeof(buf)); }
            else if (var == 4) { fill_bytes(buf, 16, c); len = 16; r = p_CryptDecrypt(S3.key[ks], 0, TRUE, 0, buf, &len); }
            else if (var == 5) { HCRYPTHASH h = 0; r = p_CryptCreateHash(S3.prov, CALG_SHA_256, 0, 7, &h); if (r) p_CryptDestroyHash(h); }
            else { HCRYPTKEY kk = 0; r = p_CryptDeriveKey(S3.prov, 0x6666, S3.h[hs], 0, &kk); if (r) p_CryptDestroyKey(kk); }
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "misuse:%u:%d:%d", var, S3.key[ks] != 0, (int)r);
        } else {
            capi_drop();
            BOOL r1;
            DWORD e1 = 0;
            if (b % 4 == 0) {
                /* CryptReleaseContext(h, 1) returns FALSE/NTE_BAD_FLAGS but still releases h on Windows */
                r1 = p_CryptReleaseContext(S3.prov, 1);
                e1 = r1 ? 0 : GetLastError();
            } else {
                r1 = p_CryptReleaseContext(S3.prov, 0);
            }
            S3.prov = 0;
            BOOL r2 = capi_acquire();
            gle = r2 ? 0 : GetLastError();
            snprintf(v, sizeof(v), "reacquire:%u:%d:%lX:%d", b % 4 == 0, (int)r1, b % 4 == 0 ? (unsigned long)e1 : 0ul,
                     (int)r2);
        }
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    if (ok) {
        capi_drop();
        if (S3.prov) p_CryptReleaseContext(S3.prov, 0);
    }
}

/* =========================================================================
 * DOMAIN 4: COM GIT, free-threaded marshaler, error info, streams, BSTR (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };
static const GUID SW_IID_IStream  = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };
static const GUID SW_IID_IMarshal = { 0x00000003, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };
static const GUID SW_IID_Custom   = { 0x53573636, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa } };
static const GUID SW_CLSID_GIT    = { 0x00000323, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };
static const GUID SW_IID_GIT      = { 0x00000146, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };
static const GUID SW_IID_ThreadInfo = { 0x000001ce, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };
static const GUID SW_IID_CtxCallback = { 0x000001da, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };
static const GUID SW_IID_IErrorInfo = { 0x1cf2b120, 0x547d, 0x101b, { 0x8e,0x65,0x08,0x00,0x2b,0x2b,0xd1,0x19 } };

static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
static HRESULT (WINAPI *p_CoCreateFreeThreadedMarshaler)(void *, void **);
static HRESULT (WINAPI *p_CoMarshalInterThreadInterfaceInStream)(const GUID *, void *, void **);
static HRESULT (WINAPI *p_CoGetInterfaceAndReleaseStream)(void *, const GUID *, void **);
static HRESULT (WINAPI *p_CoGetObjectContext)(const GUID *, void **);
static HRESULT (WINAPI *p_CoGetApartmentType)(int *, int *);
static HRESULT (WINAPI *p_CreateErrorInfo)(void **);
static HRESULT (WINAPI *p_SetErrorInfo)(ULONG, void *);
static HRESULT (WINAPI *p_GetErrorInfo)(ULONG, void **);
static BSTR    (WINAPI *p_SysAllocString)(const WCHAR *);
static BSTR    (WINAPI *p_SysAllocStringLen)(const WCHAR *, UINT);
static INT     (WINAPI *p_SysReAllocStringLen)(BSTR *, const WCHAR *, UINT);
static void    (WINAPI *p_SysFreeString)(BSTR);
static UINT    (WINAPI *p_SysStringLen)(BSTR);
static UINT    (WINAPI *p_SysStringByteLen)(BSTR);

/* VARIANT overlay: vt + 3 reserved WORDs + payload (16 bytes x86, 24 bytes x64). */
typedef struct { USHORT vt, r1, r2, r3; union { BSTR bstr; LONG l; LONGLONG ll; void *p[2]; } u; } SW_VARIANT;
static HRESULT (WINAPI *p_VariantChangeTypeEx)(SW_VARIANT *, const SW_VARIANT *, LCID, USHORT, USHORT);
static HRESULT (WINAPI *p_VariantClear)(SW_VARIANT *);

typedef HRESULT (STDMETHODCALLTYPE *PFN_GitReg)(void *, void *, const GUID *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GitRevoke)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GitGet)(void *, DWORD, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_UnmClass)(void *, const GUID *, void *, DWORD, void *, DWORD, GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SizeMax)(void *, const GUID *, void *, DWORD, void *, DWORD, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Int)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Guid)(void *, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WStr)(void *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Dw)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GuidOut)(void *, GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BstrOut)(void *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwOut)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SRead)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SWrite)(void *, const void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetSize)(void *, ULARGE_INTEGER);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Stat)(void *, STATSTG *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Clone)(void *, void **);

/* Minimal local COM object; id 1 aggregates the free-threaded marshaler for IMarshal. */
typedef struct { const void *const *vtbl; volatile LONG ref; void *ftm; } SW_OBJ;

static ULONG STDMETHODCALLTYPE obj_addref(void *This) { return (ULONG)InterlockedIncrement(&((SW_OBJ *)This)->ref); }
static ULONG STDMETHODCALLTYPE obj_release(void *This) { return (ULONG)InterlockedDecrement(&((SW_OBJ *)This)->ref); }
static HRESULT STDMETHODCALLTYPE obj_qi(void *This, const GUID *riid, void **ppv)
{
    SW_OBJ *o = (SW_OBJ *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!memcmp(riid, &SW_IID_IUnknown, sizeof(GUID)) || !memcmp(riid, &SW_IID_Custom, sizeof(GUID))) {
        *ppv = o;
        obj_addref(o);
        return S_OK;
    }
    if (o->ftm && !memcmp(riid, &SW_IID_IMarshal, sizeof(GUID))) return VCALL(o->ftm, 0, PFN_QI)(o->ftm, riid, ppv);
    return E_NOINTERFACE;
}
static const void *const g_obj_vtbl[3] = { (const void *)obj_qi, (const void *)obj_addref, (const void *)obj_release };

static const GUID *const kGitIid[3] = { &SW_IID_IUnknown, &SW_IID_Custom, &SW_IID_IStream };

static struct {
    SW_OBJ obj[2];
    void *stm;              /* system object: HGLOBAL stream */
    void *git;
    struct { DWORD cookie; int obj, used; } ck[6];
    int setup;
} S4;

static void *git_obj(uint32_t i) { return i < 2 ? (void *)&S4.obj[i] : S4.stm; }

static void *unk_of(void *p)
{
    void *u = NULL;
    if (p && SUCCEEDED(VCALL(p, 0, PFN_QI)(p, &SW_IID_IUnknown, &u)) && u) { com_rel(u); return u; }
    return NULL;
}

/* Our objects hold exactly one reference of their own once no marshaled copy is outstanding. */
static int obj_base(uint32_t i)
{
    if (i >= 2) return -1;
    for (int s = 0; s < 6; s++) if (S4.ck[s].used && S4.ck[s].obj == (int)i) return -1;
    return S4.obj[i].ref == 1;
}

static struct { void *stm; const GUID *iid; void *expect; HRESULT hr; int same; } g_um;

static DWORD WINAPI um_thread(void *arg)
{
    (void)arg;
    HRESULT ci = p_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *out = NULL;
    g_um.hr = p_CoGetInterfaceAndReleaseStream(g_um.stm, g_um.iid, &out);
    g_um.same = out ? unk_of(out) == g_um.expect : -1;
    com_rel(out);
    if (SUCCEEDED(ci)) p_CoUninitialize();
    return 0;
}

static void com_git_op(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    uint32_t s = a % 6, oi = b % 3, ii = c % 3;
    void *git = S4.git;
    if (op == 0) {
        if (S4.ck[s].used) { VCALL(git, 4, PFN_GitRevoke)(git, S4.ck[s].cookie); S4.ck[s].used = 0; }
        DWORD ck = 0;
        HRESULT hr = VCALL(git, 3, PFN_GitReg)(git, git_obj(oi), kGitIid[ii], &ck);
        if (SUCCEEDED(hr)) { S4.ck[s].cookie = ck; S4.ck[s].obj = (int)oi; S4.ck[s].used = 1; }
        snprintf(v, vn, "reg:%u:%u:%u:%08lX:%d", s, oi, ii, (unsigned long)hr, SUCCEEDED(hr) && ck != 0);
    } else if (op == 1) {
        void *out = NULL;
        if (!S4.ck[s].used) { snprintf(v, vn, "get:%u:empty", s); return; }
        HRESULT hr = VCALL(git, 5, PFN_GitGet)(git, S4.ck[s].cookie, kGitIid[ii], &out);
        int same = out ? unk_of(out) == unk_of(git_obj((uint32_t)S4.ck[s].obj)) : -1;
        com_rel(out);
        snprintf(v, vn, "get:%u:%d:%u:%08lX:%d", s, S4.ck[s].obj, ii, (unsigned long)hr, same);
    } else if (op == 2) {
        if (!S4.ck[s].used) { snprintf(v, vn, "revoke:%u:empty", s); return; }
        HRESULT hr = VCALL(git, 4, PFN_GitRevoke)(git, S4.ck[s].cookie);
        HRESULT hr2 = VCALL(git, 4, PFN_GitRevoke)(git, S4.ck[s].cookie); /* second revoke: stale cookie */
        int o = S4.ck[s].obj;
        S4.ck[s].used = 0;
        snprintf(v, vn, "revoke:%u:%d:%08lX:%08lX:%d", s, o, (unsigned long)hr, (unsigned long)hr2, obj_base((uint32_t)o));
    } else if (op == 3) {
        static const DWORD kBad[3] = { 0, 0xDEADBEEFu, 0xFFFFFFFFu };
        void *out = NULL;
        HRESULT h1 = VCALL(git, 5, PFN_GitGet)(git, kBad[ii], &SW_IID_IUnknown, &out);
        com_rel(out);
        HRESULT h2 = VCALL(git, 4, PFN_GitRevoke)(git, kBad[ii]);
        HRESULT h3 = VCALL(git, 3, PFN_GitReg)(git, NULL, &SW_IID_IUnknown, NULL);
        snprintf(v, vn, "badck:%u:%08lX:%08lX:%08lX", ii, (unsigned long)h1, (unsigned long)h2, (unsigned long)h3);
    } else if (op == 4) {
        void *stm = NULL, *out = NULL;
        HRESULT hr = p_CoMarshalInterThreadInterfaceInStream(kGitIid[ii], git_obj(oi), &stm);
        HRESULT h2 = E_FAIL;
        int same = -1, other = (int)(a & 1);
        if (SUCCEEDED(hr) && stm) {
            if (other) {
                g_um.stm = stm; g_um.iid = kGitIid[ii]; g_um.expect = unk_of(git_obj(oi)); g_um.hr = E_FAIL; g_um.same = -1;
                HANDLE t = CreateThread(NULL, 0, um_thread, NULL, 0, NULL);
                if (t) { WaitForSingleObject(t, 10000); CloseHandle(t); h2 = g_um.hr; same = g_um.same; }
                else com_rel(stm);
            } else {
                h2 = p_CoGetInterfaceAndReleaseStream(stm, kGitIid[ii], &out);
                same = out ? unk_of(out) == unk_of(git_obj(oi)) : -1;
                com_rel(out);
            }
        }
        snprintf(v, vn, "mshl:%u:%u:%d:%08lX:%08lX:%d:%d", oi, ii, other, (unsigned long)hr, (unsigned long)h2, same, obj_base(oi));
    } else if (op == 5) {
        static const DWORD kCtx[3] = { 3 /* INPROC */, 0 /* LOCAL */, 2 /* DIFFERENTMACHINE */ };
        void *ftm = NULL, *mar = NULL;
        HRESULT hr = p_CoCreateFreeThreadedMarshaler((b & 1) ? (void *)&S4.obj[0] : NULL, &ftm);
        HRESULT h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL;
        GUID cls;
        DWORD sz = 0;
        memset(&cls, 0, sizeof(cls));
        if (ftm) h2 = VCALL(ftm, 0, PFN_QI)(ftm, &SW_IID_IMarshal, &mar);
        if (mar) {
            h3 = VCALL(mar, 3, PFN_UnmClass)(mar, &SW_IID_IUnknown, &S4.obj[0], kCtx[ii], NULL, 0, &cls);
            h4 = VCALL(mar, 4, PFN_SizeMax)(mar, &SW_IID_IUnknown, &S4.obj[0], kCtx[ii], NULL, 0, &sz);
        }
        com_rel(mar); com_rel(ftm);
        /* Non-inproc sizes come from the standard marshaler (host string bindings): log the size for INPROC only. */
        snprintf(v, vn, "ftm:%lu:%08lX:%08lX:%08lX:%08lX:%08lX:%lu", (unsigned long)kCtx[ii], (unsigned long)hr,
                 (unsigned long)h2, (unsigned long)h3, (unsigned long)cls.Data1, (unsigned long)h4,
                 SUCCEEDED(h4) && kCtx[ii] == 3 ? (unsigned long)sz : 0ul);
    } else if (op == 6) {
        static const GUID *const kCtxIid[3] = { &SW_IID_ThreadInfo, &SW_IID_CtxCallback, &SW_IID_Custom };
        void *ctx = NULL;
        HRESULT hr = p_CoGetObjectContext(kCtxIid[ii], &ctx);
        int at = -1, tt = -1;
        if (ctx && ii == 0) { VCALL(ctx, 3, PFN_Int)(ctx, &at); VCALL(ctx, 4, PFN_Int)(ctx, &tt); }
        com_rel(ctx);
        snprintf(v, vn, "objctx:%u:%08lX:%d:%d", ii, (unsigned long)hr, at, tt);
    } else if (op == 7) {
        int t = -1, q = -1;
        HRESULT hr = (b & 1) ? p_CoGetApartmentType(NULL, &q) : p_CoGetApartmentType(&t, &q);
        snprintf(v, vn, "apt:%u:%08lX:%d:%d", b & 1, (unsigned long)hr, t, q);
    } else if (op == 8) {
        static const WCHAR *const kDesc[3] = { L"sweep66 failure", L"", L"\x00e9rreur" };
        uint32_t var = c % 4;
        void *cei = NULL, *ei = NULL;
        HRESULT hr = E_FAIL, h2 = E_FAIL;
        if (var == 3) { h2 = p_SetErrorInfo(0, NULL); snprintf(v, vn, "seterr_clear:%08lX", (unsigned long)h2); return; }
        hr = p_CreateErrorInfo(&cei);
        if (cei) {
            VCALL(cei, 3, PFN_Guid)(cei, &SW_IID_Custom);
            VCALL(cei, 4, PFN_WStr)(cei, L"SW66.Source");
            VCALL(cei, 5, PFN_WStr)(cei, kDesc[b % 3]);
            VCALL(cei, 7, PFN_Dw)(cei, 4200 + (DWORD)(b % 7));
            VCALL(cei, 0, PFN_QI)(cei, &SW_IID_IErrorInfo, &ei);
        }
        if (ei) h2 = p_SetErrorInfo(var == 2 ? 1u : 0u, ei);
        com_rel(ei); com_rel(cei);
        snprintf(v, vn, "seterr:%u:%u:%08lX:%08lX", var, b % 3, (unsigned long)hr, (unsigned long)h2);
    } else if (op == 9) {
        void *ei = NULL;
        HRESULT hr = p_GetErrorInfo((b % 4 == 0) ? 1u : 0u, &ei);
        BSTR d = NULL, src = NULL;
        GUID g;
        DWORD hc = 0;
        memset(&g, 0, sizeof(g));
        if (hr == S_OK && ei) {
            VCALL(ei, 3, PFN_GuidOut)(ei, &g);
            VCALL(ei, 4, PFN_BstrOut)(ei, &src);
            VCALL(ei, 5, PFN_BstrOut)(ei, &d);
            VCALL(ei, 7, PFN_DwOut)(ei, &hc);
        }
        snprintf(v, vn, "geterr:%u:%08lX:%08lX:%08X:%08X:%lu", b % 4 == 0, (unsigned long)hr, (unsigned long)g.Data1,
                 (unsigned)wfnv(src), (unsigned)wfnv(d), (unsigned long)hc);
        if (d) p_SysFreeString(d);
        if (src) p_SysFreeString(src);
        com_rel(ei);
    } else if (op == 10) {
        void *st = S4.stm, *cl = NULL;
        uint32_t var = b % 5;
        BYTE buf[64];
        ULONG n = 1 + c % 64, got = 0;
        ULARGE_INTEGER pos;
        LARGE_INTEGER d;
        HRESULT hr;
        pos.QuadPart = 0;
        d.QuadPart = (LONGLONG)(c % 200);
        if (var == 0) { fill_bytes(buf, n, c); hr = VCALL(st, 4, PFN_SWrite)(st, buf, n, &got); }
        else if (var == 1) { memset(buf, 0, sizeof(buf)); hr = VCALL(st, 3, PFN_SRead)(st, buf, n, &got); }
        else if (var == 2) { hr = VCALL(st, 5, PFN_Seek)(st, d, (DWORD)(c % 3), &pos); }
        else if (var == 3) { ULARGE_INTEGER sz; sz.QuadPart = c % 300; hr = VCALL(st, 6, PFN_SetSize)(st, sz); }
        else {
            hr = VCALL(st, 13, PFN_Clone)(st, &cl);
            if (cl) { memset(buf, 0, sizeof(buf)); VCALL(cl, 3, PFN_SRead)(cl, buf, n, &got); com_rel(cl); }
        }
        STATSTG ss;
        memset(&ss, 0, sizeof(ss));
        HRESULT hs = VCALL(st, 12, PFN_Stat)(st, &ss, 1 /* STATFLAG_NONAME */);
        LARGE_INTEGER z;
        ULARGE_INTEGER cur;
        z.QuadPart = 0;
        cur.QuadPart = 0;
        VCALL(st, 5, PFN_Seek)(st, z, STREAM_SEEK_CUR, &cur);
        snprintf(v, vn, "stm:%u:%lu:%08lX:%lu:%08X:%08lX:%llu:%llu", var, (unsigned long)n, (unsigned long)hr, (unsigned long)got,
                 (var == 1 || var == 4) ? (unsigned)fnv(buf, got) : 0u, (unsigned long)hs,
                 (unsigned long long)ss.cbSize.QuadPart, (unsigned long long)cur.QuadPart);
    } else {
        static const WCHAR *const kS[4] = { L"12345", L"-7", L"abc", L" 42 " };
        uint32_t var = b % 3;
        if (var == 0) {
            UINT n = c % 12;
            BSTR s1 = p_SysAllocStringLen(n % 3 ? L"sweep66 bstr" : NULL, n);
            UINT l1 = p_SysStringLen(s1), bl1 = p_SysStringByteLen(s1);
            INT rr = p_SysReAllocStringLen(&s1, L"realloc", 7);
            UINT l2 = p_SysStringLen(s1);
            uint32_t h = s1 ? fnv(s1, l2 * sizeof(WCHAR)) : 0;
            p_SysFreeString(s1);
            snprintf(v, vn, "bstr:%u:%u:%u:%d:%u:%08X", n, l1, bl1, rr, l2, (unsigned)h);
        } else if (var == 1) {
            SW_VARIANT src, dst;
            memset(&src, 0, sizeof(src));
            memset(&dst, 0, sizeof(dst));
            src.vt = VT_I4;
            src.u.l = (LONG)(c * 7919u) - 200000;
            HRESULT hr = p_VariantChangeTypeEx(&dst, &src, 0x0409, 0, VT_BSTR);
            uint32_t h = (SUCCEEDED(hr) && dst.vt == VT_BSTR) ? wfnv(dst.u.bstr) : 0;
            p_VariantClear(&dst);
            snprintf(v, vn, "vi4str:%ld:%08lX:%08X", (long)src.u.l, (unsigned long)hr, (unsigned)h);
        } else {
            SW_VARIANT src, dst;
            memset(&src, 0, sizeof(src));
            memset(&dst, 0, sizeof(dst));
            src.vt = VT_BSTR;
            src.u.bstr = p_SysAllocString(kS[c % 4]);
            HRESULT hr = p_VariantChangeTypeEx(&dst, &src, 0x0409, 0, VT_I4);
            snprintf(v, vn, "vstri4:%u:%08lX:%u:%ld", c % 4, (unsigned long)hr, dst.vt, SUCCEEDED(hr) ? (long)dst.u.l : 0L);
            p_VariantClear(&src);
            p_VariantClear(&dst);
        }
    }
}

static void fuzz_com_git(void)
{
    const uint64_t seed = 0x434F4D5F47495453ULL;
    HMODULE o = LoadLibraryA("ole32.dll");
    HMODULE au = LoadLibraryA("oleaut32.dll");
    LOAD(o, CoInitializeEx); LOAD(o, CoUninitialize); LOAD(o, CoCreateInstance); LOAD(o, CreateStreamOnHGlobal);
    LOAD(o, CoCreateFreeThreadedMarshaler); LOAD(o, CoMarshalInterThreadInterfaceInStream);
    LOAD(o, CoGetInterfaceAndReleaseStream); LOAD(o, CoGetObjectContext); LOAD(o, CoGetApartmentType);
    LOAD(au, CreateErrorInfo); LOAD(au, SetErrorInfo); LOAD(au, GetErrorInfo); LOAD(au, SysAllocString);
    LOAD(au, SysAllocStringLen); LOAD(au, SysReAllocStringLen); LOAD(au, SysFreeString); LOAD(au, SysStringLen);
    LOAD(au, SysStringByteLen); LOAD(au, VariantChangeTypeEx); LOAD(au, VariantClear);
    int ok = p_CoInitializeEx && p_CoUninitialize && p_CoCreateInstance && p_CreateStreamOnHGlobal &&
             p_CoCreateFreeThreadedMarshaler && p_CoMarshalInterThreadInterfaceInStream && p_CoGetInterfaceAndReleaseStream &&
             p_CoGetObjectContext && p_CoGetApartmentType && p_CreateErrorInfo && p_SetErrorInfo && p_GetErrorInfo &&
             p_SysAllocString && p_SysAllocStringLen && p_SysReAllocStringLen && p_SysFreeString && p_SysStringLen &&
             p_SysStringByteLen && p_VariantChangeTypeEx && p_VariantClear;
    HRESULT ci = ok ? p_CoInitializeEx(NULL, COINIT_MULTITHREADED) : E_FAIL;
    memset(&S4, 0, sizeof(S4));
    S4.obj[0].vtbl = g_obj_vtbl; S4.obj[0].ref = 1;
    S4.obj[1].vtbl = g_obj_vtbl; S4.obj[1].ref = 1;
    if (ok && SUCCEEDED(ci)) {
        p_CoCreateFreeThreadedMarshaler(&S4.obj[1], &S4.obj[1].ftm);
        p_CreateStreamOnHGlobal(NULL, TRUE, &S4.stm);
        p_CoCreateInstance(&SW_CLSID_GIT, NULL, CLSCTX_INPROC_SERVER, &SW_IID_GIT, &S4.git);
        S4.setup = S4.obj[1].ftm && S4.stm && S4.git;
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.com_git.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!S4.setup) { emit(k, "noapi", "0", "-"); continue; }
        com_git_op(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S4.setup) {
        for (int s = 0; s < 6; s++) if (S4.ck[s].used) VCALL(S4.git, 4, PFN_GitRevoke)(S4.git, S4.ck[s].cookie);
        p_SetErrorInfo(0, NULL);
    }
    com_rel(S4.git);
    com_rel(S4.stm);
    com_rel(S4.obj[1].ftm);
    if (SUCCEEDED(ci)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 5: ntdll Rtl string, path, version and hash helpers (200 steps)
 * ========================================================================= */
static LONG    (WINAPI *p_RtlInitUnicodeStringEx)(SW_USTR *, const WCHAR *);
static LONG    (WINAPI *p_RtlUpcaseUnicodeString)(SW_USTR *, const SW_USTR *, BOOLEAN);
static LONG    (WINAPI *p_RtlDowncaseUnicodeString)(SW_USTR *, const SW_USTR *, BOOLEAN);
static LONG    (WINAPI *p_RtlCompareUnicodeString)(const SW_USTR *, const SW_USTR *, BOOLEAN);
static BOOLEAN (WINAPI *p_RtlEqualUnicodeString)(const SW_USTR *, const SW_USTR *, BOOLEAN);
static BOOLEAN (WINAPI *p_RtlPrefixUnicodeString)(const SW_USTR *, const SW_USTR *, BOOLEAN);
static LONG    (WINAPI *p_RtlUnicodeStringToInteger)(const SW_USTR *, ULONG, ULONG *);
static LONG    (WINAPI *p_RtlIntegerToUnicodeString)(ULONG, ULONG, SW_USTR *);
static LONG    (WINAPI *p_RtlHashUnicodeString)(const SW_USTR *, BOOLEAN, ULONG, ULONG *);
static LONG    (WINAPI *p_RtlDosPathNameToNtPathName_U_WithStatus)(const WCHAR *, SW_USTR *, WCHAR **, void *);
static ULONG   (WINAPI *p_RtlDetermineDosPathNameType_U)(const WCHAR *);
static LONG    (WINAPI *p_RtlVerifyVersionInfo)(OSVERSIONINFOEXW *, ULONG, ULONGLONG);
static ULONGLONG (WINAPI *p_VerSetConditionMask)(ULONGLONG, ULONG, UCHAR);
static void    (WINAPI *p_RtlFreeUnicodeString)(SW_USTR *);

static const WCHAR *const kRtlStr[17] = {
    L"Hello", L"hello", L"HELLO WORLD", L"", L"Stra\x00dfe", L"\x0130stanbul", L"12345", L"-42", L"0x1F", L"0b101",
    L"  7", L"+99", L"4294967296", L"ffff", L"\x00e9t\x00e9", L"Ab", L"0o17" };

static struct { SW_USTR s[4]; WCHAR buf[4][128]; WCHAR longbuf[33000]; } S5;

static void us_set(uint32_t i, const WCHAR *src, size_t n)
{
    if (n > 127) n = 127;
    memmove(S5.buf[i], src, n * sizeof(WCHAR)); /* src may be this slot (in-place case mapping) */
    S5.buf[i][n] = 0;
    S5.s[i].buf = S5.buf[i];
    S5.s[i].len = (USHORT)(n * sizeof(WCHAR));
    S5.s[i].cap = (USHORT)sizeof(S5.buf[i]);
}

static uint32_t us_hash(const SW_USTR *u) { return u->buf ? fnv(u->buf, u->len) : 0; }

static void rtl_case(uint32_t op, uint32_t a, uint32_t b, char *v, size_t vn)
{
    uint32_t src = a % 4, dst = b % 4, mode = (b / 4) % 3;
    LONG (WINAPI *fn)(SW_USTR *, const SW_USTR *, BOOLEAN) = op == 1 ? p_RtlUpcaseUnicodeString : p_RtlDowncaseUnicodeString;
    SW_USTR out;
    WCHAR tiny[2];
    LONG st;
    memset(&out, 0, sizeof(out));
    if (mode == 0) {
        st = fn(&out, &S5.s[src], TRUE);
        if (st == 0) { us_set(dst, out.buf, out.len / sizeof(WCHAR)); p_RtlFreeUnicodeString(&out); }
    } else if (mode == 1) {
        /* Destination buffer of another slot (in place when dst == src). */
        WCHAR tmp[128];
        out.buf = tmp; out.len = 0; out.cap = sizeof(tmp);
        if (dst == src) out = S5.s[dst];
        st = fn(&out, &S5.s[src], FALSE);
        if (st == 0) us_set(dst, out.buf, out.len / sizeof(WCHAR));
    } else {
        out.buf = tiny; out.len = 0; out.cap = sizeof(tiny);
        st = fn(&out, &S5.s[src], FALSE);
    }
    snprintf(v, vn, "%s:%u:%u:%u:%08lX:%u:%08X", op == 1 ? "upcase" : "downcase", src, dst, mode, (unsigned long)st,
             S5.s[dst].len, (unsigned)us_hash(&S5.s[dst]));
}

static void rtl_path(uint32_t pi, char *v, size_t vn)
{
    static const WCHAR *const kP[12] = {
        L"C:\\foo\\bar.txt", L"\\\\server\\share\\dir\\f", L"\\\\?\\C:\\x\\y", L"\\\\.\\COM1", L"C:\\a\\..\\b\\.\\c",
        L"C:/x/y/", L"NUL", L"C:\\dir\\con", L"\\\\?\\UNC\\srv\\shr", L"C:\\trailing. ", L"", L"\\\\.\\pipe\\p" };
    SW_USTR nt;
    WCHAR *part = NULL;
    memset(&nt, 0, sizeof(nt));
    LONG st = p_RtlDosPathNameToNtPathName_U_WithStatus(kP[pi], &nt, &part, NULL);
    long poff = (st == 0 && part && nt.buf) ? (long)(part - nt.buf) : -1;
    snprintf(v, vn, "dos2nt:%u:%08lX:%u:%08X:%ld", pi, (unsigned long)st, st == 0 ? nt.len : 0, st == 0 ? (unsigned)us_hash(&nt) : 0u, poff);
    if (st == 0) p_RtlFreeUnicodeString(&nt);
}

static void rtl_version(uint32_t vi, char *v, size_t vn)
{
    /* Only checks every Windows 10/11 build agrees on: no build, product type or service pack values. */
    OSVERSIONINFOEXW os;
    memset(&os, 0, sizeof(os));
    os.dwOSVersionInfoSize = sizeof(os);
    ULONG mask = 0;
    ULONGLONG cond = 0;
    switch (vi) {
    case 0: os.dwMajorVersion = 6; mask = VER_MAJORVERSION; cond = p_VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL); break;
    case 1: os.dwMajorVersion = 99; mask = VER_MAJORVERSION; cond = p_VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL); break;
    case 2: os.dwMajorVersion = 10; os.dwMinorVersion = 0; mask = VER_MAJORVERSION | VER_MINORVERSION;
            cond = p_VerSetConditionMask(p_VerSetConditionMask(0, VER_MAJORVERSION, VER_EQUAL), VER_MINORVERSION, VER_EQUAL); break;
    case 3: os.dwMajorVersion = 99; mask = VER_MAJORVERSION; cond = p_VerSetConditionMask(0, VER_MAJORVERSION, VER_LESS); break;
    case 4: os.dwPlatformId = VER_PLATFORM_WIN32_NT; mask = VER_PLATFORMID; cond = p_VerSetConditionMask(0, VER_PLATFORMID, VER_EQUAL); break;
    case 5: os.dwMajorVersion = 6; mask = 0; cond = p_VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL); break;
    case 6: os.dwBuildNumber = 10240; mask = VER_BUILDNUMBER; cond = p_VerSetConditionMask(0, VER_BUILDNUMBER, VER_GREATER_EQUAL); break;
    case 7: os.dwMajorVersion = 6; mask = VER_MAJORVERSION; cond = 0; break;
    default: os.dwMajorVersion = 10; os.dwMinorVersion = 1; mask = VER_MAJORVERSION | VER_MINORVERSION;
             cond = p_VerSetConditionMask(p_VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL), VER_MINORVERSION, VER_GREATER); break;
    }
    LONG st = p_RtlVerifyVersionInfo(&os, mask, cond);
    snprintf(v, vn, "verify:%u:%lX:%016llX:%08lX", vi, (unsigned long)mask, (unsigned long long)cond, (unsigned long)st);
}

static void fuzz_nt_str_rtl(void)
{
    const uint64_t seed = 0x4E545F5254534C52ULL;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    LOAD(nt, RtlInitUnicodeStringEx); LOAD(nt, RtlUpcaseUnicodeString); LOAD(nt, RtlDowncaseUnicodeString);
    LOAD(nt, RtlCompareUnicodeString); LOAD(nt, RtlEqualUnicodeString); LOAD(nt, RtlPrefixUnicodeString);
    LOAD(nt, RtlUnicodeStringToInteger); LOAD(nt, RtlIntegerToUnicodeString); LOAD(nt, RtlHashUnicodeString);
    LOAD(nt, RtlDosPathNameToNtPathName_U_WithStatus); LOAD(nt, RtlDetermineDosPathNameType_U);
    LOAD(nt, RtlVerifyVersionInfo); LOAD(nt, VerSetConditionMask); LOAD(nt, RtlFreeUnicodeString);
    int ok = p_RtlInitUnicodeStringEx && p_RtlUpcaseUnicodeString && p_RtlDowncaseUnicodeString &&
             p_RtlCompareUnicodeString && p_RtlEqualUnicodeString && p_RtlPrefixUnicodeString &&
             p_RtlUnicodeStringToInteger && p_RtlIntegerToUnicodeString && p_RtlHashUnicodeString &&
             p_RtlDosPathNameToNtPathName_U_WithStatus && p_RtlDetermineDosPathNameType_U && p_RtlVerifyVersionInfo &&
             p_VerSetConditionMask && p_RtlFreeUnicodeString;
    memset(&S5, 0, sizeof(S5));
    for (uint32_t i = 0; i < 4; i++) us_set(i, kRtlStr[i], wcslen(kRtlStr[i]));
    for (size_t i = 0; i < 32999; i++) S5.longbuf[i] = L'a' + (WCHAR)(i % 26);

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.nt_str_rtl.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        uint32_t s1 = a % 4, s2 = b % 4;
        if (op == 0) {
            uint32_t si = c % 19;
            SW_USTR t;
            memset(&t, 0, sizeof(t));
            /* 17: NULL source (empty string); 18: 32,999 chars, beyond UNICODE_STRING's 32,767-char limit. */
            const WCHAR *src = si < 17 ? kRtlStr[si] : si == 17 ? NULL : S5.longbuf;
            LONG st = p_RtlInitUnicodeStringEx(&t, src);
            if (st == 0) us_set(s1, t.buf ? t.buf : L"", t.len / sizeof(WCHAR));
            snprintf(v, sizeof(v), "init:%u:%u:%08lX:%u:%u", s1, si, (unsigned long)st, st == 0 ? t.len : 0, st == 0 ? t.cap : 0);
        } else if (op == 1 || op == 2) {
            rtl_case(op, a, b, v, sizeof(v));
        } else if (op == 3) {
            LONG r = p_RtlCompareUnicodeString(&S5.s[s1], &S5.s[s2], (BOOLEAN)(c & 1));
            snprintf(v, sizeof(v), "cmp:%u:%u:%u:%ld", s1, s2, c & 1, (long)r);
        } else if (op == 4) {
            BOOLEAN e = p_RtlEqualUnicodeString(&S5.s[s1], &S5.s[s2], (BOOLEAN)(c & 1));
            BOOLEAN p = p_RtlPrefixUnicodeString(&S5.s[s1], &S5.s[s2], (BOOLEAN)(c & 1));
            snprintf(v, sizeof(v), "eq:%u:%u:%u:%d:%d", s1, s2, c & 1, e != 0, p != 0);
        } else if (op == 5) {
            static const ULONG kBase[7] = { 0, 2, 8, 10, 16, 7, 36 };
            ULONG val = 0xA5A5A5A5u, bi = c % 7;
            LONG st = p_RtlUnicodeStringToInteger(&S5.s[s1], kBase[bi], &val);
            snprintf(v, sizeof(v), "str2int:%u:%lu:%08lX:%lu", s1, (unsigned long)kBase[bi], (unsigned long)st,
                     st == 0 ? (unsigned long)val : 0ul);
        } else if (op == 6) {
            static const ULONG kVal[6] = { 0, 1, 255, 0x7FFFFFFFu, 0xFFFFFFFFu, 1234567 };
            static const ULONG kBase[6] = { 0, 2, 8, 10, 16, 3 };
            ULONG val = (b % 7) == 6 ? (ULONG)c * 40503u : kVal[b % 7 % 6], base = kBase[c % 6];
            WCHAR tiny[3];
            SW_USTR out;
            int small_buf = (a / 4) % 4 == 0;
            if (small_buf) { out.buf = tiny; out.len = 0; out.cap = sizeof(tiny); }
            else { out = S5.s[s1]; out.len = 0; }
            LONG st = p_RtlIntegerToUnicodeString(val, base, &out);
            if (!small_buf && st == 0) S5.s[s1].len = out.len;
            snprintf(v, sizeof(v), "int2str:%u:%lu:%lu:%d:%08lX:%u:%08X", s1, (unsigned long)val, (unsigned long)base, small_buf,
                     (unsigned long)st, st == 0 ? out.len : 0, st == 0 ? (unsigned)us_hash(&out) : 0u);
        } else if (op == 7) {
            ULONG alg = c % 3, h = 0;
            LONG st = p_RtlHashUnicodeString(&S5.s[s1], (BOOLEAN)(b & 1), alg, &h);
            snprintf(v, sizeof(v), "hash:%u:%u:%lu:%08lX:%08lX", s1, b & 1, (unsigned long)alg, (unsigned long)st, (unsigned long)h);
        } else if (op == 8) {
            rtl_path(c % 12, v, sizeof(v));
        } else if (op == 9) {
            static const WCHAR *const kT[13] = { L"foo", L"\\rooted", L"C:rel", L"\\\\?\\x", L"\\\\.\\x", L"\\\\srv\\s",
                                                 L"C:\\abs", L"\\??\\x", L"//srv/s", L"\\\\.", L"\\\\?", L"", L"C:" };
            uint32_t ti = c % 13;
            snprintf(v, sizeof(v), "pathtype:%u:%lu", ti, (unsigned long)p_RtlDetermineDosPathNameType_U(kT[ti]));
        } else if (op == 10) {
            rtl_version(c % 9, v, sizeof(v));
        } else if (op == 11) {
            ULONGLONG m = p_VerSetConditionMask((ULONGLONG)c << 20, 1u << (b % 8), (UCHAR)(1 + a % 7));
            snprintf(v, sizeof(v), "condmask:%u:%u:%016llX", b % 8, 1 + a % 7, (unsigned long long)m);
        } else if (op == 12) {
            uint32_t var = c % 5;
            LONG st;
            ULONG val = 0;
            if (var == 0) st = p_RtlHashUnicodeString(NULL, FALSE, 0, &val);
            else if (var == 1) st = p_RtlHashUnicodeString(&S5.s[s1], FALSE, 0, NULL);
            else if (var == 2) st = p_RtlUnicodeStringToInteger(&S5.s[s1], 3, &val);
            else if (var == 3) { SW_USTR nt; memset(&nt, 0, sizeof(nt)); st = p_RtlDosPathNameToNtPathName_U_WithStatus(NULL, &nt, NULL, NULL); if (st == 0) p_RtlFreeUnicodeString(&nt); }
            else { WCHAR tmp[16]; SW_USTR out = { 0, sizeof(tmp), tmp }; st = p_RtlIntegerToUnicodeString(5, 1, &out); }
            snprintf(v, sizeof(v), "misuse:%u:%08lX", var, (unsigned long)st);
        } else {
            /* Case folding round trip: upcase copy must compare equal case-insensitively. */
            SW_USTR up;
            memset(&up, 0, sizeof(up));
            LONG st = p_RtlUpcaseUnicodeString(&up, &S5.s[s1], TRUE);
            int eq = st == 0 ? p_RtlEqualUnicodeString(&up, &S5.s[s1], TRUE) != 0 : -1;
            long cmp = st == 0 ? (long)p_RtlCompareUnicodeString(&up, &S5.s[s1], TRUE) : -99;
            if (st == 0) p_RtlFreeUnicodeString(&up);
            snprintf(v, sizeof(v), "fold:%u:%08lX:%d:%ld", s1, (unsigned long)st, eq, cmp);
        }
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep66_oracle: 5 stateful FileIO/ThreadPool/CAPI/COM/Rtl fuzzers x 200 steps = 1000 transitions\n");
    fuzz_file_adv();
    fuzz_tp_v2();
    fuzz_capi_hash();
    fuzz_com_git();
    fuzz_nt_str_rtl();
    fflush(stdout);
    return 0;
}
