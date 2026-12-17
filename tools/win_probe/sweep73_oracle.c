/*
 * sweep73_oracle.c - Sweep Pack 73: RpcRt4-Binding-UUID/Shlwapi-SHReg-IStream/NtDll-Atom-Timer-KeyedEv/
 *                    IMM32-Caret-Class/WinTrust-SIP-Cat Fuzzer #39
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.rpc_uuid     (200 steps): rpcrt4 Uuid{From,To}StringW/Compare/Equal/Hash/IsNil/CreateNil on four UUID
 *                                     slots filled only from fixed strings (never UuidCreate), RpcStringBinding
 *                                     {Compose,Parse}W, RpcBindingFromStringBindingW/RpcBindingFree, RpcStringFreeW,
 *                                     RpcEpResolveBinding on NULL and fully bound handles (never the endpoint mapper)
 *   2. fuzz.shlw_reg_stm (200 steps): shlwapi SHCreateMemStream Read/Write/Seek/SetSize/Stat/Clone (never past the end,
 *                                     so no uninitialised gap bytes are hashed), SHReg*USKey/Value under a private
 *                                     HKCU\Software\TitaniaSweep73\<pid> key (deleted at the end), SHSet/GetValueW,
 *                                     SHDeleteKeyW, UrlIsW/UrlGetPartW/UrlHashW/HashData
 *   3. fuzz.nt_atom_ke   (200 steps): ntdll Rtl*AtomTable (create/add/lookup/query/pin/delete/empty/destroy; string
 *                                     atom values logged only as a class), NtCreate/Set/Cancel/QueryTimer with
 *                                     already-due or one-hour due times (an already-due timer is waited for with a
 *                                     bounded wait; remaining time logged only as "> 0"), Nt{Create,Release,WaitFor}
 *                                     KeyedEvent with 0 ms timeouts, odd keys, NULL and wrong handles
 *   4. fuzz.imm_input    (200 steps): imm32 Imm{Create,Destroy,Associate,Get,Release}Context, open/conversion status,
 *                                     composition strings on a hidden window; user32 MapVirtualKeyExW (HKL 04090409),
 *                                     GetKeyNameTextW, caret, RegisterClassExW/GetClassInfoExW/UnregisterClassW
 *   5. fuzz.sip_cat      (200 steps): crypt32 CryptSIPRetrieveSubjectGuid and wintrust CryptCATAdmin{Acquire,Acquire2,
 *                                     CalcHashFromFileHandle(2),Release}Context, IsCatalogFile, WTHelperProvDataFrom
 *                                     StateData(NULL) on synthetic PE/CAB/CAT/random/empty temp files (hashes FNV'd)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, paths, random UUIDs, string atom numbers, timer ticks or timestamps.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357373353574545ULL;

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
 * uses a first-chance VEH + longjmp limited to the main thread. */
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

#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0xDEAD0u)
#define GLE_SENTINEL 0xE0E0u
#define H(x) ((unsigned long)(x))

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

/* Private scratch names: unique per process, never logged. */
static WCHAR g_tmpdir[MAX_PATH + 1];

static void tmp_path(WCHAR *out, size_t n, const WCHAR *leaf)
{
    _snwprintf(out, n, L"%lssw73_%lu_%ls", g_tmpdir, (unsigned long)GetCurrentProcessId(), leaf);
    out[n - 1] = 0;
}

static int sgn(int r) { return r < 0 ? -1 : r > 0; }

/* =========================================================================
 * DOMAIN 1: rpcrt4 UUIDs and string bindings (200 steps)
 * ========================================================================= */
typedef long RSTAT;
static RSTAT (WINAPI *p_UuidFromStringW)(WCHAR *, GUID *);
static RSTAT (WINAPI *p_UuidToStringW)(const GUID *, WCHAR **);
static int (WINAPI *p_UuidCompare)(GUID *, GUID *, RSTAT *);
static int (WINAPI *p_UuidEqual)(GUID *, GUID *, RSTAT *);
static unsigned short (WINAPI *p_UuidHash)(GUID *, RSTAT *);
static int (WINAPI *p_UuidIsNil)(GUID *, RSTAT *);
static RSTAT (WINAPI *p_UuidCreateNil)(GUID *);
static RSTAT (WINAPI *p_RpcStringBindingComposeW)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **);
static RSTAT (WINAPI *p_RpcStringBindingParseW)(WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **);
static RSTAT (WINAPI *p_RpcBindingFromStringBindingW)(WCHAR *, void **);
static RSTAT (WINAPI *p_RpcBindingFree)(void **);
static RSTAT (WINAPI *p_RpcStringFreeW)(WCHAR **);
static RSTAT (WINAPI *p_RpcEpResolveBinding)(void *, void *);

/* RPC_CLIENT_INTERFACE without well-known endpoints: only NULL and fully bound handles reach the call. */
typedef struct { GUID g; unsigned short major, minor; } SW_SYNID;
typedef struct {
    unsigned int Length;
    SW_SYNID InterfaceId, TransferSyntax;
    void *DispatchTable;
    unsigned int RpcProtseqEndpointCount;
    void *RpcProtseqEndpoint;
    ULONG_PTR Reserved;
    const void *InterpreterInfo;
    unsigned int Flags;
} SW_RPC_IF;

#define RPC_NUS 14
static const WCHAR *const kUs[RPC_NUS] = {
    L"00000000-0000-0000-0000-000000000000", L"12345678-9abc-def0-1234-56789abcdef0",
    L"12345678-9ABC-DEF0-1234-56789ABCDEF0", L"8a885d04-1ceb-11c9-9fe8-08002b104860",
    L"ffffffff-ffff-ffff-ffff-ffffffffffff", L"{12345678-9abc-def0-1234-56789abcdef0}",
    L"12345678-9abc-def0-1234-56789abcdef", L"12345678-9abc-def0-1234-56789abcdef01",
    L"12345678x9abc-def0-1234-56789abcdef0", L"g2345678-9abc-def0-1234-56789abcdef0", L"", NULL,
    L" 2345678-9abc-def0-1234-56789abcdef0", L"12345678-9abc-def0-1234-56789abcdeF0" };
static const WCHAR *const kPs[8] = { L"ncalrpc", L"ncacn_np", L"ncacn_ip_tcp", L"ncadg_ip_udp", L"ncacn_bogus", L"",
                                     NULL, L"NCALRPC" };
static const WCHAR *const kNa[6] = { NULL, L"", L"127.0.0.1", L"\\\\.", L"localhost", L"a b" };
static const WCHAR *const kEp[6] = { NULL, L"", L"sw73ep", L"135", L"\\pipe\\sw73", L"[x]" };
static const WCHAR *const kOpt[4] = { NULL, L"", L"Security=Impersonation Dynamic False", L"opt=1,o2=2" };
static const WCHAR *const kSb[12] = {
    L"ncalrpc", L"ncalrpc:", L"ncalrpc:[sw73]", L"12345678-9abc-def0-1234-56789abcdef0@ncalrpc:[sw73]",
    L"zz@ncalrpc:[x]", L"@ncalrpc:", L"ncalrpc:[unterminated",
    L"ncacn_np:\\\\.[\\pipe\\sw73,Security=Impersonation Dynamic False]", L"", L"ncacn_ip_tcp:127.0.0.1[135]",
    L"ncadg_ip_udp:127.0.0.1[135]", L"bogus:[1]" };

static struct {
    GUID u[4];
    WCHAR *sb;              /* last composed string binding (RpcStringFreeW) */
    void *bh[2];            /* binding handles */
    WCHAR bsrc[2][160];     /* the string each handle came from */
    SW_RPC_IF itf;
} S1;

static WCHAR *wc(const WCHAR *s) { return (WCHAR *)(ULONG_PTR)s; }
static GUID *uslot(uint32_t i) { return i < 4 ? &S1.u[i] : NULL; }
static uint32_t gfnv(const GUID *g) { return g ? fnv(g, sizeof(*g)) : 0; }

static void rpc_free_str(WCHAR **s) { if (*s) { p_RpcStringFreeW(s); *s = NULL; } }

static int rpc_fully_bound(const WCHAR *src)
{
    WCHAR *ep = NULL;
    if (p_RpcStringBindingParseW(wc(src), NULL, NULL, NULL, &ep, NULL) != 0) return 0;
    int r = ep && ep[0];
    rpc_free_str(&ep);
    return r;
}

static void rpc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    RSTAT st = -7;
    if (op == 0) {
        GUID *g = uslot(a % 4);
        memset(g, 0xA5, sizeof(*g));
        st = p_UuidFromStringW(wc(kUs[b % RPC_NUS]), g);
        snprintf(v, vn, "from:%u:%u:%ld:%08X", a % 4, b % RPC_NUS, st, gfnv(g));
    } else if (op == 1 || op == 11) {
        WCHAR *s = NULL;
        GUID *g = (b % 9 == 0 && op == 1) ? NULL : uslot(a % 4);
        st = p_UuidToStringW(g, &s);
        uint32_t h = s ? wfnv(s) : 0, l = s ? (uint32_t)wcslen(s) : 0;
        RSTAT st2 = -7;
        int eq = -1;
        if (op == 11 && st == 0 && s) {
            GUID *d = uslot(b % 4);
            st2 = p_UuidFromStringW(s, d);
            RSTAT st3 = -7;
            eq = p_UuidEqual(g, d, &st3);
        }
        rpc_free_str(&s);
        snprintf(v, vn, "%s:%d:%u:%ld:%u:%08X:%ld:%d", op == 1 ? "to" : "trip", g ? (int)(a % 4) : -1, b % 4, st, l, h,
                 st2, eq);
    } else if (op == 2 || op == 3) {
        uint32_t x = a % 5, y = b % 5;
        int r = op == 2 ? p_UuidCompare(uslot(x), uslot(y), &st) : p_UuidEqual(uslot(x), uslot(y), &st);
        snprintf(v, vn, "%s:%u:%u:%d:%ld", op == 2 ? "cmp" : "eq", x, y, sgn(r), st);
    } else if (op == 4) {
        uint32_t x = a % 5;
        unsigned short hv = p_UuidHash(uslot(x), &st);
        snprintf(v, vn, "hash:%u:%u:%ld", x, (unsigned)hv, st);
    } else if (op == 5) {
        uint32_t x = a % 5;
        RSTAT stn = -7;
        if (x < 4 && b % 3 == 0) stn = p_UuidCreateNil(uslot(x));
        int r = p_UuidIsNil(uslot(x), &st);
        snprintf(v, vn, "nil:%u:%ld:%d:%ld", x, stn, r, st);
    } else if (op == 6) {
        WCHAR *out = NULL;
        const WCHAR *obj = c % 3 ? NULL : kUs[(c >> 2) % 5];
        st = p_RpcStringBindingComposeW(wc(obj), wc(kPs[a % 8]), wc(kNa[b % 6]), wc(kEp[(b >> 4) % 6]),
                                        wc(kOpt[(c >> 4) % 4]), (c >> 8) % 7 ? &out : NULL);
        uint32_t h = out ? wfnv(out) : 0, l = out ? (uint32_t)wcslen(out) : 0;
        if (out && l < 150) { rpc_free_str(&S1.sb); S1.sb = out; }
        else rpc_free_str(&out);
        snprintf(v, vn, "compose:%u:%u:%u:%u:%u:%ld:%u:%08X", c % 3 ? 99u : (c >> 2) % 5, a % 8, b % 6, (b >> 4) % 6,
                 (c >> 4) % 4, st, l, h);
    } else if (op == 7) {
        const WCHAR *src = (a % 4 && S1.sb) ? S1.sb : kSb[b % 12];
        WCHAR *o[5] = { NULL, NULL, NULL, NULL, NULL };
        st = p_RpcStringBindingParseW(wc(src), c & 1 ? &o[0] : NULL, c & 2 ? &o[1] : NULL, c & 4 ? &o[2] : NULL,
                                      c & 8 ? &o[3] : NULL, c & 16 ? &o[4] : NULL);
        uint32_t h = 2166136261u;
        for (int i = 0; i < 5; i++) {
            h = fnv_acc(h, o[i] ? "+" : "-", 1);
            if (o[i]) h = fnv_acc(h, o[i], wcslen(o[i]) * sizeof(WCHAR));
            rpc_free_str(&o[i]);
        }
        snprintf(v, vn, "parse:%d:%u:%ld:%08X", src == S1.sb ? -1 : (int)(b % 12), c % 32, st, h);
    } else if (op == 8) {
        const WCHAR *src = (a % 3 && S1.sb) ? S1.sb : kSb[b % 12];
        uint32_t s = c % 2;
        void *h = NULL;
        st = p_RpcBindingFromStringBindingW(wc(src), &h);
        if (st == 0 && h) {
            if (S1.bh[s]) p_RpcBindingFree(&S1.bh[s]);
            S1.bh[s] = h;
            wcsncpy(S1.bsrc[s], src, 159);
            S1.bsrc[s][159] = 0;
        }
        snprintf(v, vn, "bind:%d:%u:%ld:%d", src == S1.sb ? -1 : (int)(b % 12), s, st, h != NULL);
    } else if (op == 9) {
        uint32_t s = a % 3;
        void *nul = NULL;
        void **ph = s < 2 ? &S1.bh[s] : &nul;
        int had = *ph != NULL;
        st = p_RpcBindingFree(ph);
        snprintf(v, vn, "free:%u:%d:%ld:%d", s, had, st, *ph != NULL);
    } else {
        uint32_t s = a % 3;
        void *h = s < 2 ? S1.bh[s] : NULL;
        if (h && !rpc_fully_bound(S1.bsrc[s])) { snprintf(v, vn, "resolve:%u:partial", s); return; }
        st = p_RpcEpResolveBinding(h, &S1.itf);
        snprintf(v, vn, "resolve:%u:%d:%ld", s, h != NULL, st);
    }
}

static void fuzz_rpc_uuid(void)
{
    const uint64_t seed = 0x5250435555494437ULL;
    HMODULE m = LoadLibraryA("rpcrt4.dll");
    LOAD(m, UuidFromStringW); LOAD(m, UuidToStringW); LOAD(m, UuidCompare); LOAD(m, UuidEqual); LOAD(m, UuidHash);
    LOAD(m, UuidIsNil); LOAD(m, UuidCreateNil); LOAD(m, RpcStringBindingComposeW); LOAD(m, RpcStringBindingParseW);
    LOAD(m, RpcBindingFromStringBindingW); LOAD(m, RpcBindingFree); LOAD(m, RpcStringFreeW); LOAD(m, RpcEpResolveBinding);
    int ok = p_UuidFromStringW && p_UuidToStringW && p_UuidCompare && p_UuidEqual && p_UuidHash && p_UuidIsNil &&
             p_UuidCreateNil && p_RpcStringBindingComposeW && p_RpcStringBindingParseW && p_RpcBindingFromStringBindingW &&
             p_RpcBindingFree && p_RpcStringFreeW && p_RpcEpResolveBinding;
    static const GUID kIf = { 0x5357A073u, 0x1234u, 0x5678u, { 0x9A, 0xBC, 0xDE, 0xF0, 0x12, 0x34, 0x56, 0x78 } };
    static const GUID kNdr = { 0x8A885D04u, 0x1CEBu, 0x11C9u, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } };
    memset(&S1, 0, sizeof(S1));
    S1.itf.Length = sizeof(S1.itf);
    S1.itf.InterfaceId.g = kIf; S1.itf.InterfaceId.major = 1;
    S1.itf.TransferSyntax.g = kNdr; S1.itf.TransferSyntax.major = 2;

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.rpc_uuid.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        if (rng_u32(8) == 0) op = 11;
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        rpc_step(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        rpc_free_str(&S1.sb);
        for (int i = 0; i < 2; i++) if (S1.bh[i]) p_RpcBindingFree(&S1.bh[i]);
    }
}

/* =========================================================================
 * DOMAIN 2: shlwapi memory streams, SHReg US keys, URL hashing (200 steps)
 * ========================================================================= */
static IStream *(WINAPI *p_SHCreateMemStream)(const BYTE *, UINT);
static LONG (WINAPI *p_SHRegCreateUSKeyW)(const WCHAR *, REGSAM, HANDLE, HANDLE *, DWORD);
static LONG (WINAPI *p_SHRegWriteUSValueW)(HANDLE, const WCHAR *, DWORD, const void *, DWORD, DWORD);
static LONG (WINAPI *p_SHRegQueryUSValueW)(HANDLE, const WCHAR *, DWORD *, void *, DWORD *, BOOL, void *, DWORD);
static LONG (WINAPI *p_SHRegEnumUSValueW)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, void *, DWORD *, int);
static LONG (WINAPI *p_SHRegDeleteUSValueW)(HANDLE, const WCHAR *, int);
static LONG (WINAPI *p_SHRegCloseUSKey)(HANDLE);
static DWORD (WINAPI *p_SHGetValueW)(HKEY, const WCHAR *, const WCHAR *, DWORD *, void *, DWORD *);
static DWORD (WINAPI *p_SHSetValueW)(HKEY, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD);
static DWORD (WINAPI *p_SHDeleteKeyW)(HKEY, const WCHAR *);
static DWORD (WINAPI *p_SHDeleteEmptyKeyW)(HKEY, const WCHAR *);
static BOOL (WINAPI *p_UrlIsW)(const WCHAR *, int);
static HRESULT (WINAPI *p_UrlGetPartW)(const WCHAR *, WCHAR *, DWORD *, DWORD, DWORD);
static HRESULT (WINAPI *p_UrlHashW)(const WCHAR *, BYTE *, DWORD);
static HRESULT (WINAPI *p_HashData)(const BYTE *, DWORD, BYTE *, DWORD);
static void (WINAPI *p_CoTaskMemFree)(void *);

/* IStream: 3 Read 4 Write 5 Seek 6 SetSize 12 Stat 13 Clone */
typedef HRESULT (STDMETHODCALLTYPE *PFN_RW)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetSize)(void *, ULARGE_INTEGER);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Stat)(void *, STATSTG *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Clone)(void *, void **);

static const WCHAR *const kVn[5] = { L"", L"Alpha", L"beta", L"VeryLongValueName_0123456789", L"Sub\\Name" };
static const WCHAR *const kUrl[10] = {
    L"http://example.com/a/b.html?q=1#frag", L"https://user:pw@host.example:8443/p", L"file:///C:/dir/x.txt",
    L"ftp://ftp.example.org/pub/", L"mailto:someone@example.com", L"about:blank", L"C:\\not\\a\\url",
    L"res://shdoclvw.dll/x.htm", L"http://[::1]:80/v6", L"" };

static struct {
    void *stm, *cln;
    HANDLE us;
    WCHAR key[96], sub[112];
    BYTE buf[600];
} S2;

static HRESULT stm_size(void *s, ULONGLONG *sz)
{
    STATSTG st;
    memset(&st, 0, sizeof(st));
    HRESULT hr = VCALL(s, 12, PFN_Stat)(s, &st, STATFLAG_NONAME);
    *sz = SUCCEEDED(hr) ? st.cbSize.QuadPart : 0;
    return hr;
}

static ULONGLONG stm_pos(void *s)
{
    LARGE_INTEGER z;
    ULARGE_INTEGER p;
    z.QuadPart = 0;
    p.QuadPart = 0;
    VCALL(s, 5, PFN_Seek)(s, z, STREAM_SEEK_CUR, &p);
    return p.QuadPart;
}

static void stm_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    if (op == 0 || !S2.stm) {
        com_rel(S2.cln); S2.cln = NULL;
        com_rel(S2.stm);
        uint32_t n = a % 4 && a % 7 != 1 ? a % 64 : 0; /* NULL init only with 0 bytes: no unspecified contents */
        fill_bytes(S2.buf, n, b);
        S2.stm = p_SHCreateMemStream(a % 7 == 1 ? NULL : S2.buf, n);
        ULONGLONG sz = 0;
        HRESULT hr = S2.stm ? stm_size(S2.stm, &sz) : E_FAIL;
        snprintf(v, vn, "create:%u:%d:%d:%08lX:%u", n, a % 7 == 1, S2.stm != NULL, H(hr), (unsigned)sz);
        return;
    }
    void *s = (b % 4 == 3 && S2.cln) ? S2.cln : S2.stm;
    int ic = s == S2.cln;
    HRESULT hr;
    if (op == 1) {
        ULONG n = a % 5 ? a % 300 : 0, done = 0xEEEE;
        fill_bytes(S2.buf, n, c);
        hr = VCALL(s, 4, PFN_RW)(s, S2.buf, n, c % 5 ? &done : NULL);
        snprintf(v, vn, "write:%d:%lu:%08lX:%lu:%u", ic, (unsigned long)n, H(hr), (unsigned long)done, (unsigned)stm_pos(s));
    } else if (op == 2) {
        ULONG n = a % 300, done = 0xEEEE;
        memset(S2.buf, 0xCC, sizeof(S2.buf));
        hr = VCALL(s, 3, PFN_RW)(s, S2.buf, n, &done);
        snprintf(v, vn, "read:%d:%lu:%08lX:%lu:%08X:%u", ic, (unsigned long)n, H(hr), (unsigned long)done,
                 fnv(S2.buf, done <= n ? done : 0), (unsigned)stm_pos(s));
    } else if (op == 3) {
        /* Targets stay within [0, size] (or go negative): bytes past the end are never read back. */
        ULONGLONG sz = 0, pos = stm_pos(s);
        stm_size(s, &sz);
        uint32_t mode = b % 4;
        LONGLONG tgt = (c % 6 == 0) ? -1 - (LONGLONG)(a % 5) : (LONGLONG)(a % (sz + 1));
        LARGE_INTEGER off;
        ULARGE_INTEGER np;
        np.QuadPart = 0xEEEE;
        off.QuadPart = mode == 0 ? tgt : mode == 1 ? tgt - (LONGLONG)pos : mode == 2 ? tgt - (LONGLONG)sz : 0;
        hr = VCALL(s, 5, PFN_Seek)(s, off, mode, c % 7 ? &np : NULL);
        snprintf(v, vn, "seek:%d:%u:%lld:%08lX:%lld:%u", ic, mode, tgt, H(hr), c % 7 ? (long long)np.QuadPart : -2,
                 (unsigned)stm_pos(s));
    } else if (op == 4) {
        ULONGLONG sz = 0;
        HRESULT h1 = S_OK;
        if (a % 3 == 0) {
            stm_size(s, &sz);
            ULARGE_INTEGER ns;
            ns.QuadPart = sz ? (b >> 4) % sz : 0; /* only shrink: grown bytes are not specified */
            h1 = VCALL(s, 6, PFN_SetSize)(s, ns);
            if (stm_pos(s) > ns.QuadPart) { /* a write past the new end would leave an unspecified gap */
                LARGE_INTEGER to;
                to.QuadPart = (LONGLONG)ns.QuadPart;
                VCALL(s, 5, PFN_Seek)(s, to, STREAM_SEEK_SET, NULL);
            }
        }
        STATSTG st;
        memset(&st, 0, sizeof(st));
        hr = VCALL(s, 12, PFN_Stat)(s, c % 11 ? &st : NULL, c % 2 ? STATFLAG_NONAME : STATFLAG_DEFAULT);
        if (st.pwcsName && p_CoTaskMemFree) p_CoTaskMemFree(st.pwcsName);
        snprintf(v, vn, "stat:%d:%u:%08lX:%u:%08lX:%lu:%u:%u", ic, a % 3 == 0, H(h1), c % 11 != 0, H(hr),
                 (unsigned long)st.type, (unsigned)st.cbSize.QuadPart, (unsigned)stm_pos(s));
    } else {
        void *nc = NULL;
        hr = VCALL(S2.stm, 13, PFN_Clone)(S2.stm, &nc);
        if (SUCCEEDED(hr) && nc) { com_rel(S2.cln); S2.cln = nc; }
        else com_rel(nc);
        snprintf(v, vn, "clone:%08lX:%d:%u", H(hr), nc != NULL, S2.cln ? (unsigned)stm_pos(S2.cln) : 0u);
    }
}

static void reg_data(uint32_t sel, uint32_t seed, DWORD *type, BYTE *buf, DWORD *cb)
{
    static const DWORD kT[6] = { REG_SZ, REG_DWORD, REG_BINARY, REG_QWORD, REG_EXPAND_SZ, REG_MULTI_SZ };
    *type = kT[sel % 6];
    if (*type == REG_SZ || *type == REG_EXPAND_SZ || *type == REG_MULTI_SZ) {
        static const WCHAR *const kS[4] = { L"text", L"", L"C:\\Some Dir\\file.ext", L"\x00E9t\x00E9 73" };
        const WCHAR *s = kS[seed % 4];
        size_t l = wcslen(s);
        memcpy(buf, s, (l + 1) * sizeof(WCHAR));
        if (*type == REG_MULTI_SZ) { memcpy(buf + (l + 1) * 2, L"two\0", 10); l += 5; }
        *cb = (DWORD)((l + 1) * sizeof(WCHAR));
    } else if (*type == REG_DWORD) { memcpy(buf, &seed, 4); *cb = 4; }
    else if (*type == REG_QWORD) { ULONGLONG q = (ULONGLONG)seed << 24 | 0x73; memcpy(buf, &q, 8); *cb = 8; }
    else { *cb = seed % 40; fill_bytes(buf, *cb, seed); }
}

static void reg_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    BYTE data[128];
    DWORD type = 0, cb = 0;
    LONG r;
    if (op == 12 && c % 3) op = 11;
    if (op >= 7 && op <= 10 && !S2.us) op = 6; /* no key yet: open one */
    if (op == 6) {
        if (S2.us && a % 4 == 0) { r = p_SHRegCloseUSKey(S2.us); S2.us = NULL; snprintf(v, vn, "uclose:%ld", r); return; }
        HANDLE nh = NULL;
        r = p_SHRegCreateUSKeyW(S2.key, KEY_ALL_ACCESS, NULL, &nh, b % 4 ? 0x2 /* SHREGSET_FORCE_HKCU */ : 0x1);
        if (r == 0 && nh) { if (S2.us) p_SHRegCloseUSKey(S2.us); S2.us = nh; }
        snprintf(v, vn, "ucreate:%u:%ld:%d", b % 4 ? 2u : 1u, r, nh != NULL);
        return;
    }
    const WCHAR *vname = kVn[a % 5];
    if (op == 7) {
        reg_data(b, c, &type, data, &cb);
        r = p_SHRegWriteUSValueW(S2.us, vname, type, data, cb, c % 5 == 0 ? 0x1 /* SHREGSET_HKCU */ : 0x2);
        snprintf(v, vn, "uwrite:%u:%lu:%lu:%ld", a % 5, (unsigned long)type, (unsigned long)cb, r);
    } else if (op == 8) {
        static const DWORD kCb[5] = { 0, 2, 4, 16, 128 };
        DWORD dflt = 0x7373;
        cb = kCb[b % 5];
        memset(data, 0xCC, sizeof(data));
        type = 0xEE;
        r = p_SHRegQueryUSValueW(S2.us, vname, &type, b % 7 == 6 ? NULL : data, &cb, c % 2, c % 3 ? NULL : &dflt,
                                 c % 3 ? 0 : 4);
        snprintf(v, vn, "uquery:%u:%lu:%u:%u:%ld:%lu:%lu:%08X", a % 5, (unsigned long)kCb[b % 5], b % 7 == 6, c % 6, r,
                 (unsigned long)type, (unsigned long)cb, r == 0 && b % 7 != 6 ? fnv(data, cb <= 128 ? cb : 0) : 0);
    } else if (op == 9) {
        WCHAR nm[64];
        DWORD nl = b % 4 ? 64 : 3;
        cb = 128;
        memset(data, 0xCC, sizeof(data));
        wmemset(nm, L'#', 64);
        static const int kEf[3] = { 0 /* DEFAULT */, 1 /* HKCU */, 0x10 /* HKLM */ };
        r = p_SHRegEnumUSValueW(S2.us, a % 7, nm, &nl, &type, data, &cb, kEf[c % 3]);
        snprintf(v, vn, "uenum:%u:%lu:%u:%ld:%lu:%08X:%lu:%lu", a % 7, b % 4 ? 64ul : 3ul, c % 3, r,
                 (unsigned long)nl, r == 0 ? wfnv(nm) : 0, (unsigned long)type, (unsigned long)cb);
    } else if (op == 10) {
        static const int kDf[3] = { 0 /* DEFAULT */, 1 /* HKCU */, 0x11 /* BOTH */ };
        r = p_SHRegDeleteUSValueW(S2.us, vname, kDf[b % 3]);
        snprintf(v, vn, "udel:%u:%u:%ld", a % 5, b % 3, r);
    } else if (op == 11) {
        const WCHAR *sub = c % 4 == 0 ? S2.key : S2.sub;
        if (b % 2) {
            reg_data(b >> 1, c, &type, data, &cb);
            r = (LONG)p_SHSetValueW(HKEY_CURRENT_USER, sub, vname, type, data, cb);
            snprintf(v, vn, "shset:%u:%d:%lu:%lu:%ld", a % 5, sub == S2.key, (unsigned long)type, (unsigned long)cb, r);
        } else {
            cb = (c >> 4) % 3 ? 128 : 2;
            memset(data, 0xCC, sizeof(data));
            r = (LONG)p_SHGetValueW(HKEY_CURRENT_USER, sub, vname, &type, data, &cb);
            snprintf(v, vn, "shget:%u:%d:%u:%ld:%lu:%lu:%08X", a % 5, sub == S2.key, (c >> 4) % 3 != 0, r,
                     (unsigned long)type, (unsigned long)cb, r == 0 ? fnv(data, cb <= 128 ? cb : 0) : 0);
        }
    } else {
        r = (LONG)p_SHDeleteKeyW(HKEY_CURRENT_USER, S2.sub);
        snprintf(v, vn, "shdelkey:%ld", r);
    }
}

static void url_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    const WCHAR *u = kUrl[a % 10];
    if (op == 13) {
        static const int kIs[7] = { 0 /* URL */, 1 /* OPAQUE */, 2 /* NOHISTORY */, 3 /* FILEURL */, 4 /* APPLIABLE */,
                                    5 /* DIRECTORY */, 6 /* HASQUERY */ };
        BOOL r = p_UrlIsW(u, kIs[b % 7]);
        WCHAR out[128];
        static const DWORD kP[7] = { 1 /* SCHEME */, 2 /* HOSTNAME */, 3 /* USERNAME */, 4 /* PASSWORD */, 5 /* PORT */,
                                     6 /* QUERY */, 99 };
        DWORD cch = c % 4 ? 128 : 2;
        wmemset(out, L'#', 128);
        HRESULT hr = p_UrlGetPartW(u, out, &cch, kP[(c >> 2) % 7], (c >> 5) % 2 /* URL_PARTFLAG_KEEPSCHEME */);
        snprintf(v, vn, "url:%u:%u:%d:%u:%u:%08lX:%lu:%08X", a % 10, b % 7, r, (c >> 2) % 7, c % 4 != 0, H(hr),
                 (unsigned long)cch, SUCCEEDED(hr) ? wfnv(out) : 0);
    } else {
        BYTE out[320];
        DWORD n = (b % 6 == 0) ? 0 : (b % 6 == 1) ? 300 : 1 + b % 33;
        memset(out, 0, sizeof(out));
        HRESULT hr = b % 2 ? p_UrlHashW(u, out, n) : 0;
        fill_bytes(S2.buf, c % 70, c);
        HRESULT h2 = p_HashData(c % 9 ? S2.buf : NULL, c % 70, out + 300, (c >> 3) % 21);
        snprintf(v, vn, "hash:%u:%lu:%08lX:%08lX:%08X", a % 10, (unsigned long)n, H(hr), H(h2), fnv(out, sizeof(out)));
    }
}

static void fuzz_shlw_reg_stm(void)
{
    const uint64_t seed = 0x53484C5752454737ULL;
    HMODULE m = LoadLibraryA("shlwapi.dll");
    LOAD(m, SHCreateMemStream); LOAD(m, SHRegCreateUSKeyW); LOAD(m, SHRegWriteUSValueW); LOAD(m, SHRegQueryUSValueW);
    LOAD(m, SHRegEnumUSValueW); LOAD(m, SHRegDeleteUSValueW); LOAD(m, SHRegCloseUSKey); LOAD(m, SHGetValueW);
    LOAD(m, SHSetValueW); LOAD(m, SHDeleteKeyW); LOAD(m, SHDeleteEmptyKeyW); LOAD(m, UrlIsW); LOAD(m, UrlGetPartW);
    LOAD(m, UrlHashW); LOAD(m, HashData);
    HMODULE ole = LoadLibraryA("ole32.dll");
    LOAD(ole, CoTaskMemFree);
    if (!p_SHCreateMemStream && m) { /* exported by ordinal 12 only on some older builds */
        FARPROC fp = GetProcAddress(m, (LPCSTR)(ULONG_PTR)12);
        memcpy(&p_SHCreateMemStream, &fp, sizeof(fp));
    }
    int ok = p_SHCreateMemStream && p_SHRegCreateUSKeyW && p_SHRegWriteUSValueW && p_SHRegQueryUSValueW &&
             p_SHRegEnumUSValueW && p_SHRegDeleteUSValueW && p_SHRegCloseUSKey && p_SHGetValueW && p_SHSetValueW &&
             p_SHDeleteKeyW && p_SHDeleteEmptyKeyW && p_UrlIsW && p_UrlGetPartW && p_UrlHashW && p_HashData;
    memset(&S2, 0, sizeof(S2));
    _snwprintf(S2.key, 95, L"Software\\TitaniaSweep73\\%lu", (unsigned long)GetCurrentProcessId());
    _snwprintf(S2.sub, 111, L"%ls\\Sub", S2.key);
    if (ok) p_SHDeleteKeyW(HKEY_CURRENT_USER, S2.key);

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.shlw_reg_stm.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 5) stm_step(op, a, b, c, v, sizeof(v));
        else if (op <= 12) reg_step(op, a, b, c, v, sizeof(v));
        else url_step(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        com_rel(S2.cln);
        com_rel(S2.stm);
        if (S2.us) p_SHRegCloseUSKey(S2.us);
        p_SHDeleteKeyW(HKEY_CURRENT_USER, S2.key);
        p_SHDeleteEmptyKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaSweep73");
    }
}

/* =========================================================================
 * DOMAIN 3: ntdll atom tables, timers, keyed events (200 steps)
 * ========================================================================= */
typedef LONG SW_NTST;
static SW_NTST (WINAPI *p_RtlCreateAtomTable)(ULONG, void **);
static SW_NTST (WINAPI *p_RtlAddAtomToAtomTable)(void *, const WCHAR *, USHORT *);
static SW_NTST (WINAPI *p_RtlLookupAtomInAtomTable)(void *, const WCHAR *, USHORT *);
static SW_NTST (WINAPI *p_RtlQueryAtomInAtomTable)(void *, USHORT, ULONG *, ULONG *, WCHAR *, ULONG *);
static SW_NTST (WINAPI *p_RtlPinAtomInAtomTable)(void *, USHORT);
static SW_NTST (WINAPI *p_RtlDeleteAtomFromAtomTable)(void *, USHORT);
static SW_NTST (WINAPI *p_RtlEmptyAtomTable)(void *, BOOLEAN);
static SW_NTST (WINAPI *p_RtlDestroyAtomTable)(void *);
static SW_NTST (WINAPI *p_NtCreateTimer)(HANDLE *, ACCESS_MASK, void *, int);
static SW_NTST (WINAPI *p_NtSetTimer)(HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
static SW_NTST (WINAPI *p_NtCancelTimer)(HANDLE, BOOLEAN *);
static SW_NTST (WINAPI *p_NtQueryTimer)(HANDLE, int, void *, ULONG, ULONG *);
static SW_NTST (WINAPI *p_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, void *, ULONG);
static SW_NTST (WINAPI *p_NtReleaseKeyedEvent)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
static SW_NTST (WINAPI *p_NtWaitForKeyedEvent)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
static SW_NTST (WINAPI *p_NtWaitForSingleObject)(HANDLE, BOOLEAN, LARGE_INTEGER *);
static SW_NTST (WINAPI *p_NtClose)(HANDLE);

#define AT_NN 14
static WCHAR g_at_long[2][260];
static const WCHAR *const kAn[AT_NN - 2] = { L"Alpha", L"ALPHA", L"beta", L"#123", L"#0", L"#49152", L"#49151", L"#abc",
                                             L"", L"Gamma\x00E9", L"#00123", L"#-1" };

static struct {
    void *tbl;
    USHORT atom[AT_NN];     /* last atom each name produced */
    HANDLE tmr[2], ke, ev;
} S3;

static const WCHAR *at_name(uint32_t i) { return i < AT_NN - 2 ? kAn[i] : g_at_long[i - (AT_NN - 2)]; }

/* String atoms (>= 0xC000) are handle-table indexes: only their class is logged. */
static void at_fmt(char *o, size_t n, USHORT a)
{
    if (a >= 0xC000) snprintf(o, n, "S");
    else snprintf(o, n, "%u", (unsigned)a);
}

static void atom_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    char as[12];
    SW_NTST st;
    if (S3.tbl && op == 0 && a % 3 == 0) {
        st = p_RtlDestroyAtomTable(S3.tbl);
        S3.tbl = NULL;
        memset(S3.atom, 0, sizeof(S3.atom));
        snprintf(v, vn, "destroy:%08lX", H(st));
        return;
    }
    if (!S3.tbl) {
        static const ULONG kSz[4] = { 0, 1, 37, 1000 };
        void *t = NULL;
        st = p_RtlCreateAtomTable(kSz[b % 4], &t);
        S3.tbl = t;
        snprintf(v, vn, "create:%lu:%08lX:%d", (unsigned long)kSz[b % 4], H(st), t != NULL);
        return;
    }
    if (op == 0) op = 1;
    uint32_t ni = a % AT_NN;
    USHORT at = 0xEEEE;
    if (op == 1 || op == 2) {
        st = op == 1 ? p_RtlAddAtomToAtomTable(S3.tbl, at_name(ni), &at) : p_RtlLookupAtomInAtomTable(S3.tbl, at_name(ni), &at);
        int same = st >= 0 && S3.atom[ni] == at;
        if (st >= 0) S3.atom[ni] = at;
        at_fmt(as, sizeof(as), st >= 0 ? at : 0);
        snprintf(v, vn, "%s:%u:%08lX:%s:%d", op == 1 ? "add" : "lookup", ni, H(st), as, same);
        return;
    }
    /* Target: a remembered atom, a fixed integer atom, or a bogus string atom. */
    static const USHORT kFix[4] = { 123, 0, 0xC0FE, 0xFFFF };
    uint32_t ts = b % 6;
    USHORT t = ts < 2 ? S3.atom[ni] : kFix[ts - 2];
    if (op == 3) {
        static const ULONG kNl[5] = { 0, 2, 8, 64, 600 };
        WCHAR nm[300];
        ULONG ref = 0xEE, pin = 0xEE, nl = kNl[c % 5];
        wmemset(nm, L'#', 300);
        st = p_RtlQueryAtomInAtomTable(S3.tbl, t, (c >> 3) % 4 ? &ref : NULL, (c >> 5) % 4 ? &pin : NULL,
                                       (c >> 7) % 5 ? nm : NULL, &nl);
        uint32_t h = 0;
        if (st >= 0 && (c >> 7) % 5 && nl < 600) h = fnv(nm, nl);
        at_fmt(as, sizeof(as), t);
        snprintf(v, vn, "query:%u:%s:%lu:%08lX:%lu:%lu:%lu:%08X", ts, as, (unsigned long)kNl[c % 5], H(st),
                 (unsigned long)ref, (unsigned long)pin, (unsigned long)nl, h);
    } else if (op == 4) {
        st = p_RtlPinAtomInAtomTable(S3.tbl, t);
        at_fmt(as, sizeof(as), t);
        snprintf(v, vn, "pin:%u:%s:%08lX", ts, as, H(st));
    } else if (op == 5) {
        st = p_RtlDeleteAtomFromAtomTable(S3.tbl, t);
        at_fmt(as, sizeof(as), t);
        snprintf(v, vn, "delete:%u:%s:%08lX", ts, as, H(st));
    } else {
        st = p_RtlEmptyAtomTable(S3.tbl, (BOOLEAN)(c % 2));
        snprintf(v, vn, "empty:%u:%08lX", c % 2, H(st));
    }
}

static HANDLE nt_target(uint32_t sel, HANDLE own)
{
    switch (sel % 8) {
    case 0: return NULL;
    case 1: return BOGUS_HANDLE;
    case 2: return S3.ev;
    default: return own;
    }
}

static void timer_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    uint32_t s = a % 2;
    SW_NTST st;
    if (op == 8 || !S3.tmr[s]) {
        if (S3.tmr[s] && b % 3 == 0) {
            st = p_NtClose(S3.tmr[s]);
            S3.tmr[s] = NULL;
            snprintf(v, vn, "tclose:%u:%08lX", s, H(st));
            return;
        }
        HANDLE h = NULL;
        int ty = c % 5 == 4 ? 2 /* invalid */ : (int)(c % 2);
        st = p_NtCreateTimer(&h, TIMER_ALL_ACCESS, NULL, ty);
        if (st >= 0 && h) { if (S3.tmr[s]) p_NtClose(S3.tmr[s]); S3.tmr[s] = h; }
        snprintf(v, vn, "tcreate:%u:%d:%08lX:%d", s, ty, H(st), h != NULL);
        return;
    }
    HANDLE h = nt_target(b, S3.tmr[s]);
    if (op == 9) {
        /* Due: absolute 1601 (past), 0, relative one hour, NULL. Periodic timers only with a one-hour period. */
        uint32_t d = c % 7;
        LARGE_INTEGER due;
        due.QuadPart = d <= 1 ? 1 : d <= 3 ? 0 : d <= 5 ? -36000000000LL : 0;
        LONG period = (c >> 3) % 3 == 0 ? 3600000 : 0;
        BOOLEAN prev = 0xEE;
        st = p_NtSetTimer(h, d == 6 ? NULL : &due, NULL, NULL, FALSE, period, (c >> 5) % 3 ? &prev : NULL);
        /* An already-due timer fires through the timer machinery: a bounded wait makes its state settle. */
        SW_NTST ws = -1;
        if (st >= 0 && d <= 3 && h == S3.tmr[s]) {
            LARGE_INTEGER to;
            to.QuadPart = -20000000LL;
            ws = p_NtWaitForSingleObject(h, FALSE, &to);
        }
        snprintf(v, vn, "tset:%u:%u:%u:%ld:%08lX:%u:%08lX", s, b % 8, d, (long)period, H(st),
                 (c >> 5) % 3 ? (unsigned)prev : 2u, H(ws));
    } else if (op == 10) {
        BOOLEAN cur = 0xEE;
        st = p_NtCancelTimer(h, c % 3 ? &cur : NULL);
        snprintf(v, vn, "tcancel:%u:%u:%08lX:%u", s, b % 8, H(st), c % 3 ? (unsigned)cur : 2u);
    } else if (op == 11) {
        struct { LARGE_INTEGER rem; BOOLEAN state; BYTE pad[7]; } ti;
        static const ULONG kLen[6] = { 16, 16, 16, 12, 24, 0 };
        ULONG len = kLen[c % 6], ret = 0xEE;
        int cls = (c >> 2) % 5 == 0 ? 1 : 0;
        memset(&ti, 0, sizeof(ti));
        st = p_NtQueryTimer(h, cls, &ti, len, (c >> 4) % 3 ? &ret : NULL);
        snprintf(v, vn, "tquery:%u:%u:%d:%lu:%08lX:%d:%u:%lu", s, b % 8, cls, (unsigned long)len, H(st),
                 st >= 0 ? ti.rem.QuadPart > 0 : -1, st >= 0 ? (unsigned)ti.state : 9u,
                 (c >> 4) % 3 ? (unsigned long)ret : 99ul);
    } else {
        LARGE_INTEGER z;
        z.QuadPart = 0;
        st = p_NtWaitForSingleObject(h, FALSE, &z);
        snprintf(v, vn, "twait:%u:%u:%08lX", s, b % 8, H(st));
    }
}

static void ke_step(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    SW_NTST st;
    if (!S3.ke || a % 9 == 0) {
        if (S3.ke && b % 2) {
            st = p_NtClose(S3.ke);
            S3.ke = NULL;
            snprintf(v, vn, "kclose:%08lX", H(st));
            return;
        }
        HANDLE h = NULL;
        st = p_NtCreateKeyedEvent(&h, 0x3 | STANDARD_RIGHTS_REQUIRED, NULL, c % 6 == 0 ? 1 : 0);
        if (st >= 0 && h) { if (S3.ke) p_NtClose(S3.ke); S3.ke = h; }
        snprintf(v, vn, "kcreate:%u:%08lX:%d", c % 6 == 0, H(st), h != NULL);
        return;
    }
    /* Never an infinite wait: every call has a 0 ms timeout, NULL handle = the global keyed event. */
    static const ULONG_PTR kKey[5] = { 0x1000, 0x1001, 0, 0x7FFE, 0x5357 };
    HANDLE h = nt_target(b, S3.ke);
    void *key = (void *)kKey[c % 5];
    LARGE_INTEGER z;
    z.QuadPart = 0;
    st = (a % 2) ? p_NtReleaseKeyedEvent(h, key, FALSE, &z) : p_NtWaitForKeyedEvent(h, key, FALSE, &z);
    snprintf(v, vn, "%s:%u:%u:%08lX", a % 2 ? "krelease" : "kwait", b % 8, c % 5, H(st));
}

static void fuzz_nt_atom_ke(void)
{
    const uint64_t seed = 0x4E5441544F4D4B45ULL;
    HMODULE m = GetModuleHandleA("ntdll.dll");
    LOAD(m, RtlCreateAtomTable); LOAD(m, RtlAddAtomToAtomTable); LOAD(m, RtlLookupAtomInAtomTable);
    LOAD(m, RtlQueryAtomInAtomTable); LOAD(m, RtlPinAtomInAtomTable); LOAD(m, RtlDeleteAtomFromAtomTable);
    LOAD(m, RtlEmptyAtomTable); LOAD(m, RtlDestroyAtomTable); LOAD(m, NtCreateTimer); LOAD(m, NtSetTimer);
    LOAD(m, NtCancelTimer); LOAD(m, NtQueryTimer); LOAD(m, NtCreateKeyedEvent); LOAD(m, NtReleaseKeyedEvent);
    LOAD(m, NtWaitForKeyedEvent); LOAD(m, NtWaitForSingleObject); LOAD(m, NtClose);
    int ok = p_RtlCreateAtomTable && p_RtlAddAtomToAtomTable && p_RtlLookupAtomInAtomTable && p_RtlQueryAtomInAtomTable &&
             p_RtlPinAtomInAtomTable && p_RtlDeleteAtomFromAtomTable && p_RtlEmptyAtomTable && p_RtlDestroyAtomTable &&
             p_NtCreateTimer && p_NtSetTimer && p_NtCancelTimer && p_NtQueryTimer && p_NtCreateKeyedEvent &&
             p_NtReleaseKeyedEvent && p_NtWaitForKeyedEvent && p_NtWaitForSingleObject && p_NtClose;
    memset(&S3, 0, sizeof(S3));
    for (int i = 0; i < 2; i++) {
        wmemset(g_at_long[i], L'L', 255 + i);
        g_at_long[i][255 + i] = 0;
    }
    S3.ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.nt_atom_ke.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 6) atom_step(op, a, b, c, v, sizeof(v));
        else if (op <= 12) timer_step(op == 7 ? 12 : op, a, b, c, v, sizeof(v));
        else ke_step(a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        if (S3.tbl) p_RtlDestroyAtomTable(S3.tbl);
        for (int i = 0; i < 2; i++) if (S3.tmr[i]) { p_NtCancelTimer(S3.tmr[i], NULL); p_NtClose(S3.tmr[i]); }
        if (S3.ke) p_NtClose(S3.ke);
    }
    if (S3.ev) CloseHandle(S3.ev);
}

/* =========================================================================
 * DOMAIN 4: imm32 input contexts, keyboard names, caret, window classes (200 steps)
 * ========================================================================= */
typedef LRESULT (WINAPI *SW_WNDPROC)(HWND, UINT, WPARAM, LPARAM);
static HANDLE (WINAPI *p_ImmCreateContext)(void);
static BOOL (WINAPI *p_ImmDestroyContext)(HANDLE);
static HANDLE (WINAPI *p_ImmAssociateContext)(HWND, HANDLE);
static HANDLE (WINAPI *p_ImmGetContext)(HWND);
static BOOL (WINAPI *p_ImmReleaseContext)(HWND, HANDLE);
static BOOL (WINAPI *p_ImmGetOpenStatus)(HANDLE);
static BOOL (WINAPI *p_ImmSetOpenStatus)(HANDLE, BOOL);
static BOOL (WINAPI *p_ImmGetConversionStatus)(HANDLE, DWORD *, DWORD *);
static BOOL (WINAPI *p_ImmSetConversionStatus)(HANDLE, DWORD, DWORD);
static BOOL (WINAPI *p_ImmSetCompositionStringW)(HANDLE, DWORD, void *, DWORD, void *, DWORD);
static LONG (WINAPI *p_ImmGetCompositionStringW)(HANDLE, DWORD, void *, DWORD);
static UINT (WINAPI *p_MapVirtualKeyExW)(UINT, UINT, HKL);
static int (WINAPI *p_GetKeyNameTextW)(LONG, WCHAR *, int);
static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p_GetClassInfoExW)(HINSTANCE, const WCHAR *, WNDCLASSEXW *);
static BOOL (WINAPI *p_UnregisterClassW)(const WCHAR *, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU,
                                        HINSTANCE, void *);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_CreateCaret)(HWND, HBITMAP, int, int);
static BOOL (WINAPI *p_SetCaretPos)(int, int);
static BOOL (WINAPI *p_GetCaretPos)(POINT *);
static BOOL (WINAPI *p_DestroyCaret)(void);

static const WCHAR *const kCls[5] = { L"Sw73ClsA", L"sw73clsa", L"Sw73ClsB", L"Sw73Win", L"#32770" };

static struct {
    HWND hw;
    HANDLE ctx[2], dflt;
    HINSTANCE inst;
} S4;

/* HIMCs are classified, never printed. */
static char imc_cls(HANDLE h)
{
    if (!h) return 'N';
    if (h == S4.ctx[0]) return '0';
    if (h == S4.ctx[1]) return '1';
    if (h == S4.dflt) return 'D';
    return 'X';
}

static HANDLE imc_target(uint32_t sel)
{
    switch (sel % 6) {
    case 0: return S4.ctx[0];
    case 1: return S4.ctx[1];
    case 2: return S4.dflt;
    case 3: return NULL;
    case 4: return BOGUS_HANDLE;
    default: return S4.ctx[0] ? S4.ctx[0] : S4.dflt;
    }
}

static void imm_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    HANDLE t = imc_target(b);
    BOOL r;
    DWORD gle;
    if (op == 0) {
        uint32_t s = a % 2;
        HANDLE h = p_ImmCreateContext();
        if (h) { if (S4.ctx[s]) p_ImmDestroyContext(S4.ctx[s]); S4.ctx[s] = h; }
        snprintf(v, vn, "create:%u:%d", s, h != NULL);
    } else if (op == 1) {
        uint32_t s = a % 3;
        HANDLE h = s < 2 ? S4.ctx[s] : BOGUS_HANDLE;
        SetLastError(GLE_SENTINEL);
        r = p_ImmDestroyContext(h);
        gle = GetLastError();
        if (s < 2 && r) S4.ctx[s] = NULL;
        snprintf(v, vn, "destroy:%u:%d:%d:%lu", s, h != NULL, r, (unsigned long)gle);
    } else if (op == 2) {
        if (t == BOGUS_HANDLE) t = NULL;
        HANDLE prev = p_ImmAssociateContext(S4.hw, t);
        HANDLE now = p_ImmGetContext(S4.hw);
        char pc = imc_cls(prev), nc = imc_cls(now);
        if (now) p_ImmReleaseContext(S4.hw, now);
        snprintf(v, vn, "assoc:%c:%c:%c", imc_cls(t), pc, nc);
    } else if (op == 3) {
        HWND w = a % 4 ? S4.hw : NULL;
        HANDLE h = p_ImmGetContext(w);
        char hc = imc_cls(h);
        r = h ? p_ImmReleaseContext(w, h) : -1;
        snprintf(v, vn, "get:%d:%c:%d", w != NULL, hc, r);
    } else if (op == 4) {
        BOOL s1 = -1;
        if (a % 2) s1 = p_ImmSetOpenStatus(t, (BOOL)(c % 2));
        BOOL g = p_ImmGetOpenStatus(t);
        snprintf(v, vn, "open:%c:%u:%d:%d", imc_cls(t), a % 2 ? c % 2 : 9u, s1, g);
    } else if (op == 5) {
        static const DWORD kConv[5] = { 0, 1 /* NATIVE */, 0x9 /* NATIVE|FULLSHAPE */, 0x10 /* ROMAN */, 0xFFFFFFFFu };
        static const DWORD kSent[4] = { 0, 1, 8, 0x20 };
        BOOL s1 = -1;
        if (a % 2) s1 = p_ImmSetConversionStatus(t, kConv[c % 5], kSent[(c >> 3) % 4]);
        DWORD conv = 0xEE, sent = 0xEE;
        BOOL g = p_ImmGetConversionStatus(t, (c >> 6) % 4 ? &conv : NULL, (c >> 8) % 4 ? &sent : NULL);
        snprintf(v, vn, "conv:%c:%u:%u:%d:%d:%lX:%lX", imc_cls(t), a % 2 ? c % 5 : 9u, (c >> 3) % 4, s1, g,
                 (unsigned long)conv, (unsigned long)sent);
    } else {
        static const WCHAR *const kComp[4] = { L"abc", L"\x3042\x3044", L"", L"composition-73" };
        static const DWORD kIdx[4] = { 0x9 /* SCS_SETSTR */, 0x11 /* SCS_CHANGEATTR */, 0x12 /* SCS_CHANGECLAUSE */, 0x7 };
        static const DWORD kGcs[5] = { 0x8 /* GCS_COMPSTR */, 0x800 /* GCS_RESULTSTR */, 0x1 /* COMPREADSTR */,
                                       0x80 /* CURSORPOS */, 0x4000 };
        WCHAR buf[64];
        BOOL s1 = -1;
        if (a % 3) {
            const WCHAR *cs = kComp[c % 4];
            memcpy(buf, cs, (wcslen(cs) + 1) * sizeof(WCHAR));
            s1 = p_ImmSetCompositionStringW(t, kIdx[(c >> 2) % 4], buf, (DWORD)(wcslen(cs) * sizeof(WCHAR)), NULL, 0);
        }
        uint32_t gi = (c >> 4) % 5;
        DWORD cb = (c >> 7) % 3 == 0 ? 0 : (c >> 7) % 3 == 1 ? 2 : sizeof(buf);
        memset(buf, 0, sizeof(buf));
        LONG g = p_ImmGetCompositionStringW(t, kGcs[gi], cb ? buf : NULL, cb);
        snprintf(v, vn, "comp:%c:%u:%u:%d:%u:%lu:%ld:%08X", imc_cls(t), a % 3 ? c % 4 : 9u, (c >> 2) % 4, s1, gi,
                 (unsigned long)cb, g, fnv(buf, sizeof(buf)));
    }
}

static void kbd_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    if (op == 7) {
        static const UINT kVk[12] = { 'A', 'Z', '0', VK_RETURN, VK_SPACE, VK_SHIFT, VK_LSHIFT, VK_F1, VK_NUMPAD5,
                                      VK_OEM_1, VK_DELETE, 0xFF };
        static const UINT kSc[8] = { 0x1E, 0x2C, 0x0B, 0x1C, 0x39, 0x2A, 0x53, 0xE01D };
        uint32_t ty = b % 6; /* 0 VK_TO_VSC 1 VSC_TO_VK 2 VK_TO_CHAR 3 VSC_TO_VK_EX 4 VK_TO_VSC_EX 5 invalid */
        UINT code = (ty == 1 || ty == 3) ? kSc[a % 8] : kVk[a % 12];
        HKL hkl = (HKL)(ULONG_PTR)(c % 4 ? 0x04090409u : 0);
        UINT r = p_MapVirtualKeyExW(code, ty, hkl);
        snprintf(v, vn, "mapvk:%u:%u:%d:%X", ty, (ty == 1 || ty == 3) ? a % 8 : a % 12, hkl != NULL, r);
    } else if (op == 8) {
        static const LONG kSc[12] = { 0x1E, 0x01, 0x1C, 0x11C, 0x39, 0x2A, 0x3B, 0x153, 0x00, 0x7F, 0x45, 0x15B };
        static const int kCch[5] = { 0, 1, 2, 4, 64 };
        WCHAR nm[64];
        LONG lp = (kSc[a % 12] & 0xFF) << 16 | (kSc[a % 12] & 0x100 ? 1L << 24 : 0) | (b % 3 == 0 ? 1L << 25 : 0);
        int cch = kCch[c % 5];
        wmemset(nm, L'#', 64);
        int r = p_GetKeyNameTextW(lp, cch ? nm : NULL, cch);
        snprintf(v, vn, "keyname:%u:%u:%d:%d:%08X", a % 12, b % 3 == 0, cch, r, r > 0 && r < 64 ? fnv(nm, (size_t)r * 2) : 0);
    } else {
        POINT pt = { -1, -1 };
        BOOL r1 = -1, r2 = -1, r3;
        if (a % 4 == 0) r1 = p_CreateCaret(b % 5 ? S4.hw : NULL, NULL, (int)(b % 9), (int)(c % 17));
        else if (a % 4 == 1) r1 = p_DestroyCaret();
        if (a % 4 != 1) r2 = p_SetCaretPos((int)(c % 40) - 5, (int)(b % 30) - 5);
        r3 = p_GetCaretPos(&pt);
        snprintf(v, vn, "caret:%u:%d:%d:%d:%ld:%ld", a % 4, r1, r2, r3, r3 ? (long)pt.x : 0, r3 ? (long)pt.y : 0);
    }
}

static void cls_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    uint32_t ci = a % 5;
    const WCHAR *cn = kCls[ci];
    HINSTANCE inst = b % 5 ? S4.inst : NULL;
    DWORD gle;
    if (op == 10) {
        static const UINT kSz[3] = { sizeof(WNDCLASSEXW), sizeof(WNDCLASSEXW) - 4, 0 };
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = kSz[c % 6 == 0 ? (c >> 3) % 3 : 0];
        wc.style = (c >> 5) % 2 ? CS_HREDRAW | CS_VREDRAW : CS_GLOBALCLASS;
        wc.lpfnWndProc = (c >> 6) % 9 ? p_DefWindowProcW : NULL;
        wc.cbClsExtra = (int)((c >> 7) % 3) * 8;
        wc.cbWndExtra = (int)((c >> 9) % 4) * 4;
        wc.hInstance = inst;
        wc.lpszClassName = cn;
        SetLastError(GLE_SENTINEL);
        ATOM at = p_RegisterClassExW(&wc);
        gle = GetLastError();
        snprintf(v, vn, "reg:%u:%u:%d:%lu", ci, wc.cbSize == sizeof(WNDCLASSEXW) ? 0u : (c >> 3) % 3 + 1, at != 0,
                 at ? 0ul : (unsigned long)gle);
    } else if (op == 11) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        SetLastError(GLE_SENTINEL);
        BOOL r = p_GetClassInfoExW(inst, cn, &wc);
        gle = GetLastError();
        snprintf(v, vn, "info:%u:%d:%d:%lu:%lX:%d:%d:%d:%d", ci, inst != NULL, r, r ? 0ul : (unsigned long)gle,
                 r ? (unsigned long)wc.style : 0ul, r ? wc.cbClsExtra : -1, r ? wc.cbWndExtra : -1,
                 r && ci < 4 ? wc.lpfnWndProc == p_DefWindowProcW : -1, r && ci < 4 ? wc.hInstance == S4.inst : -1);
    } else {
        SetLastError(GLE_SENTINEL);
        BOOL r = p_UnregisterClassW(cn, inst);
        gle = GetLastError();
        snprintf(v, vn, "unreg:%u:%d:%d:%lu", ci, inst != NULL, r, r ? 0ul : (unsigned long)gle);
    }
}

static void fuzz_imm_input(void)
{
    const uint64_t seed = 0x494D4D494E505554ULL;
    HMODULE im = LoadLibraryA("imm32.dll"), us = LoadLibraryA("user32.dll");
    LOAD(im, ImmCreateContext); LOAD(im, ImmDestroyContext); LOAD(im, ImmAssociateContext); LOAD(im, ImmGetContext);
    LOAD(im, ImmReleaseContext); LOAD(im, ImmGetOpenStatus); LOAD(im, ImmSetOpenStatus); LOAD(im, ImmGetConversionStatus);
    LOAD(im, ImmSetConversionStatus); LOAD(im, ImmSetCompositionStringW); LOAD(im, ImmGetCompositionStringW);
    LOAD(us, MapVirtualKeyExW); LOAD(us, GetKeyNameTextW); LOAD(us, RegisterClassExW); LOAD(us, GetClassInfoExW);
    LOAD(us, UnregisterClassW); LOAD(us, CreateWindowExW); LOAD(us, DestroyWindow); LOAD(us, DefWindowProcW);
    LOAD(us, CreateCaret); LOAD(us, SetCaretPos); LOAD(us, GetCaretPos); LOAD(us, DestroyCaret);
    int ok = p_ImmCreateContext && p_ImmDestroyContext && p_ImmAssociateContext && p_ImmGetContext && p_ImmReleaseContext &&
             p_ImmGetOpenStatus && p_ImmSetOpenStatus && p_ImmGetConversionStatus && p_ImmSetConversionStatus &&
             p_ImmSetCompositionStringW && p_ImmGetCompositionStringW && p_MapVirtualKeyExW && p_GetKeyNameTextW &&
             p_RegisterClassExW && p_GetClassInfoExW && p_UnregisterClassW && p_CreateWindowExW && p_DestroyWindow &&
             p_DefWindowProcW && p_CreateCaret && p_SetCaretPos && p_GetCaretPos && p_DestroyCaret;
    memset(&S4, 0, sizeof(S4));
    S4.inst = GetModuleHandleW(NULL);
    if (ok) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = p_DefWindowProcW;
        wc.hInstance = S4.inst;
        wc.lpszClassName = kCls[3];
        p_RegisterClassExW(&wc);
        S4.hw = p_CreateWindowExW(0, kCls[3], L"sw73", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, S4.inst, NULL);
        S4.dflt = S4.hw ? p_ImmGetContext(S4.hw) : NULL;
        if (S4.dflt) p_ImmReleaseContext(S4.hw, S4.dflt);
        if (!S4.hw) ok = 0;
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.imm_input.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 6) imm_step(op, a, b, c, v, sizeof(v));
        else if (op <= 9) kbd_step(op, a, b, c, v, sizeof(v));
        else cls_step(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S4.hw) {
        p_DestroyCaret();
        p_ImmAssociateContext(S4.hw, S4.dflt);
        for (int i = 0; i < 2; i++) if (S4.ctx[i]) p_ImmDestroyContext(S4.ctx[i]);
        p_DestroyWindow(S4.hw);
    }
    if (ok || S4.hw) for (int i = 0; i < 4; i++) p_UnregisterClassW(kCls[i], S4.inst);
}

/* =========================================================================
 * DOMAIN 5: SIP subject GUIDs, catalog admin hashing (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_CryptSIPRetrieveSubjectGuid)(const WCHAR *, HANDLE, GUID *);
static BOOL (WINAPI *p_CryptCATAdminAcquireContext)(HANDLE *, const GUID *, DWORD);
static BOOL (WINAPI *p_CryptCATAdminAcquireContext2)(HANDLE *, const GUID *, const WCHAR *, const void *, DWORD);
static BOOL (WINAPI *p_CryptCATAdminCalcHashFromFileHandle)(HANDLE, DWORD *, BYTE *, DWORD);
static BOOL (WINAPI *p_CryptCATAdminCalcHashFromFileHandle2)(HANDLE, HANDLE, DWORD *, BYTE *, DWORD);
static BOOL (WINAPI *p_CryptCATAdminReleaseContext)(HANDLE, DWORD);
static BOOL (WINAPI *p_IsCatalogFile)(HANDLE, WCHAR *);
static void *(WINAPI *p_WTHelperProvDataFromStateData)(HANDLE);

#define SIP_NF 8
#define SIP_MAX 0x600
static struct {
    WCHAR path[SIP_NF + 1][MAX_PATH + 40];
    HANDLE ctx[2];
    BYTE buf[SIP_MAX];
} S5;

static void put16(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put32(BYTE *p, uint32_t v) { put16(p, v & 0xFFFF); put16(p + 2, v >> 16); }

/* Minimal PE32 image: headers at 0..0x200, one .text section at 0x200..0x400. */
static size_t mk_pe(BYTE *p, uint32_t seed)
{
    memset(p, 0, SIP_MAX);
    fill_bytes(p + 0x200, 0x200, seed);
    p[0] = 'M'; p[1] = 'Z';
    put32(p + 0x3C, 0x40);
    memcpy(p + 0x40, "PE\0\0", 4);
    BYTE *fh = p + 0x44, *oh = p + 0x58, *sh = p + 0x138;
    put16(fh, 0x14C); put16(fh + 2, 1); put16(fh + 16, 0xE0); put16(fh + 18, 0x0102);
    put16(oh, 0x10B); oh[2] = 14;
    put32(oh + 4, 0x200); put32(oh + 16, 0x1000); put32(oh + 20, 0x1000); put32(oh + 28, 0x400000);
    put32(oh + 32, 0x1000); put32(oh + 36, 0x200); put16(oh + 40, 6); put16(oh + 48, 6); put32(oh + 56, 0x2000);
    put32(oh + 60, 0x200); put16(oh + 68, 3); put32(oh + 72, 0x100000); put32(oh + 76, 0x1000);
    put32(oh + 80, 0x100000); put32(oh + 84, 0x1000); put32(oh + 92, 16);
    memcpy(sh, ".text", 5);
    put32(sh + 8, 0x200); put32(sh + 12, 0x1000); put32(sh + 16, 0x200); put32(sh + 20, 0x200);
    put32(sh + 36, 0x60000020u);
    return 0x400;
}

/* PKCS#7 SignedData (no certs, no signers) carrying a minimal CTL (content type szOID_CTL) whose subject usage is
 * szOID_CATALOG_LIST and subject algorithm szOID_CATALOG_LIST_MEMBER: the shape of a real .cat file. */
static const BYTE kCat[92] = {
    0x30, 0x5A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x4D, 0x30, 0x4B, 0x02, 0x01,
    0x01, 0x31, 0x00, 0x30, 0x42, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x01, 0xA0, 0x35, 0x30,
    0x33, 0x30, 0x0C, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x01, 0x04, 0x04, 0x73, 0x77,
    0x37, 0x33, 0x17, 0x0D, 0x32, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x0E,
    0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x02, 0x05, 0x00, 0x31, 0x00 };

/* Files: 0 PE, 1 PE + checksum, 2 PE + certificate table, 3 truncated PE, 4 PE with bad e_lfanew, 5 CAB, 6 CAT,
 * 7 random/empty. Contents depend only on (kind, seed). */
static size_t mk_file(uint32_t kind, uint32_t seed, BYTE *p)
{
    size_t n;
    switch (kind) {
    case 0: return mk_pe(p, seed);
    case 1: n = mk_pe(p, seed); put32(p + 0x58 + 64, seed | 1); return n;
    case 2:
        n = mk_pe(p, seed);
        put32(p + 0x58 + 128, 0x400); put32(p + 0x58 + 132, 16);
        put32(p + 0x400, 16); put16(p + 0x404, 0x200); put16(p + 0x406, 2);
        fill_bytes(p + 0x408, 8, seed ^ 0x55u);
        return 0x410;
    case 3: mk_pe(p, seed); return seed % 2 ? 0x150 : 0x300;
    case 4: n = mk_pe(p, seed); put32(p + 0x3C, 0x7FFFFFF0u); return n;
    case 5:
        n = 36 + seed % 200;
        fill_bytes(p, n, seed);
        memset(p, 0, 36);
        memcpy(p, "MSCF", 4); put32(p + 8, (uint32_t)n); put32(p + 16, 36); p[24] = 3; p[25] = 1;
        return n;
    case 6:
        memcpy(p, kCat, sizeof(kCat));
        if (seed % 3 == 0) p[34] ^= 0x07; /* inner content type 1.3.6.1.4.1.311.10.6: not a CTL */
        return sizeof(kCat);
    default:
        n = seed % 4 ? 8 + seed % 900 : 0;
        if (n > SIP_MAX) n = SIP_MAX;
        fill_bytes(p, n, seed);
        if (n >= 4) memcpy(p, "RND!", 4);
        return n;
    }
}

static size_t sip_write(uint32_t kind, uint32_t seed, uint32_t *h)
{
    size_t n = mk_file(kind, seed, S5.buf);
    *h = fnv(S5.buf, n);
    HANDLE f = CreateFileW(S5.path[kind], GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return (size_t)-1;
    DWORD w = 0;
    BOOL ok = WriteFile(f, S5.buf, (DWORD)n, &w, NULL);
    CloseHandle(f);
    return ok && w == n ? n : (size_t)-1;
}

static HANDLE sip_open(uint32_t kind)
{
    return CreateFileW(S5.path[kind], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
}

static void sip_hash(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const DWORD kCb[5] = { 0, 20, 19, 32, 64 };
    uint32_t kind = a % SIP_NF, fs = b % 8;
    HANDLE f = fs == 0 ? INVALID_HANDLE_VALUE : fs == 1 ? NULL : sip_open(kind);
    BYTE hash[64];
    DWORD cb = kCb[c % 5], gle;
    memset(hash, 0xCC, sizeof(hash));
    BOOL r;
    SetLastError(GLE_SENTINEL);
    if (op == 4) {
        r = p_CryptCATAdminCalcHashFromFileHandle(f, (c >> 3) % 9 ? &cb : NULL, cb ? hash : NULL, (c >> 6) % 7 == 0);
    } else {
        uint32_t s = (c >> 12) % 2;
        if ((c >> 9) % 5 && !S5.ctx[s]) { /* empty slot: acquire a SHA256 context first (fs + 20 in the row) */
            HANDLE h = NULL;
            if (p_CryptCATAdminAcquireContext2(&h, NULL, L"SHA256", NULL, 0) && h) S5.ctx[s] = h;
            fs += 20;
            SetLastError(GLE_SENTINEL);
        }
        HANDLE ctx = (c >> 9) % 5 == 0 ? NULL : S5.ctx[s];
        r = p_CryptCATAdminCalcHashFromFileHandle2(ctx, f, (c >> 3) % 9 ? &cb : NULL, cb ? hash : NULL,
                                                   (c >> 6) % 7 == 0);
        if (!ctx) fs += 10;
    }
    gle = GetLastError();
    if (f && f != INVALID_HANDLE_VALUE) CloseHandle(f);
    snprintf(v, vn, "%s:%u:%u:%lu:%u:%d:%lu:%lu:%08X", op == 4 ? "calc1" : "calc2", kind, fs, (unsigned long)kCb[c % 5],
             (c >> 6) % 7 == 0, r, r ? 0ul : (unsigned long)gle, (unsigned long)cb,
             r && cb <= 64 ? fnv(hash, cb) : 0);
}

static void sip_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const GUID kDrv = { 0xF750E6C3u, 0x38EEu, 0x11D1u, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    BOOL r;
    DWORD gle;
    if (op == 0) {
        uint32_t kind = a % SIP_NF, h = 0;
        size_t n = sip_write(kind, b, &h);
        snprintf(v, vn, "gen:%u:%ld:%08X", kind, (long)n, h);
    } else if (op == 1) {
        uint32_t kind = a % (SIP_NF + 1), mode = b % 4; /* 0 name 1 handle 2 both 3 none */
        HANDLE f = (mode == 1 || mode == 2) && kind < SIP_NF ? sip_open(kind) : NULL;
        GUID g;
        memset(&g, 0, sizeof(g));
        SetLastError(GLE_SENTINEL);
        r = p_CryptSIPRetrieveSubjectGuid(mode == 0 || mode == 2 ? S5.path[kind] : NULL, f, &g);
        gle = GetLastError();
        if (f && f != INVALID_HANDLE_VALUE) CloseHandle(f);
        snprintf(v, vn, "sipguid:%u:%u:%d:%lu:%08X", kind, mode, r, r ? 0ul : (unsigned long)gle, r ? gfnv(&g) : 0);
    } else if (op == 2 || op == 3) {
        static const WCHAR *const kAlg[6] = { L"SHA256", L"SHA1", NULL, L"MD5", L"sha256", L"SHA512" };
        /* Only NULL and DRIVER_ACTION_VERIFY: another subsystem GUID may create a CatRoot directory on Windows. */
        uint32_t s = a % 2, gs = b % 2;
        const GUID *sub = gs ? &kDrv : NULL;
        HANDLE h = NULL;
        SetLastError(GLE_SENTINEL);
        r = op == 2 ? p_CryptCATAdminAcquireContext(&h, sub, c % 7 == 0)
                    : p_CryptCATAdminAcquireContext2(&h, sub, kAlg[(c >> 3) % 6], NULL, c % 7 == 0);
        gle = GetLastError();
        if (r && h) { if (S5.ctx[s]) p_CryptCATAdminReleaseContext(S5.ctx[s], 0); S5.ctx[s] = h; }
        snprintf(v, vn, "%s:%u:%u:%u:%u:%d:%lu:%d", op == 2 ? "acq" : "acq2", s, gs, op == 3 ? (c >> 3) % 6 : 9u,
                 c % 7 == 0, r, r ? 0ul : (unsigned long)gle, h != NULL);
    } else if (op == 4 || op == 5) {
        sip_hash(op, a, b, c, v, vn);
    } else if (op == 6) {
        uint32_t s = a % 3;
        HANDLE h = s < 2 ? S5.ctx[s] : NULL;
        SetLastError(GLE_SENTINEL);
        r = p_CryptCATAdminReleaseContext(h, (h && b % 5 == 0) ? 1 : 0);
        gle = GetLastError();
        if (s < 2 && h) S5.ctx[s] = NULL; /* released even when the flags are refused: never reuse it */
        snprintf(v, vn, "rel:%u:%d:%u:%d:%lu", s, h != NULL, (h && b % 5 == 0), r, r ? 0ul : (unsigned long)gle);
    } else if (op == 7) {
        uint32_t kind = a % SIP_NF, mode = b % 3; /* 0 handle 1 name 2 both */
        HANDLE f = mode != 1 ? sip_open(kind) : NULL;
        if (f == INVALID_HANDLE_VALUE) f = NULL;
        SetLastError(GLE_SENTINEL);
        r = p_IsCatalogFile(f, mode != 0 ? S5.path[kind] : NULL);
        if (f) CloseHandle(f);
        snprintf(v, vn, "iscat:%u:%u:%d", kind, mode, r);
    } else {
        void *pd = p_WTHelperProvDataFromStateData(NULL);
        snprintf(v, vn, "provdata:%d", pd != NULL);
    }
}

static void fuzz_sip_cat(void)
{
    const uint64_t seed = 0x5349504341543733ULL;
    HMODULE cr = LoadLibraryA("crypt32.dll"), wt = LoadLibraryA("wintrust.dll");
    LOAD(cr, CryptSIPRetrieveSubjectGuid); LOAD(wt, CryptCATAdminAcquireContext); LOAD(wt, CryptCATAdminAcquireContext2);
    LOAD(wt, CryptCATAdminCalcHashFromFileHandle); LOAD(wt, CryptCATAdminCalcHashFromFileHandle2);
    LOAD(wt, CryptCATAdminReleaseContext); LOAD(wt, IsCatalogFile); LOAD(wt, WTHelperProvDataFromStateData);
    int ok = p_CryptSIPRetrieveSubjectGuid && p_CryptCATAdminAcquireContext && p_CryptCATAdminAcquireContext2 &&
             p_CryptCATAdminCalcHashFromFileHandle && p_CryptCATAdminCalcHashFromFileHandle2 &&
             p_CryptCATAdminReleaseContext && p_IsCatalogFile && p_WTHelperProvDataFromStateData;
    memset(&S5, 0, sizeof(S5));
    for (uint32_t i = 0; i <= SIP_NF; i++) {
        WCHAR leaf[16];
        _snwprintf(leaf, 16, L"%u.%ls", i, i == 6 ? L"cat" : L"bin"); /* index SIP_NF is never created */
        leaf[15] = 0;
        tmp_path(S5.path[i], MAX_PATH + 40, leaf);
    }
    for (uint32_t i = 0; ok && i < SIP_NF; i++) {
        uint32_t h;
        sip_write(i, 0x73 + i, &h);
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.sip_cat.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(9), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        sip_step(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) for (int i = 0; i < 2; i++) if (S5.ctx[i]) p_CryptCATAdminReleaseContext(S5.ctx[i], 0);
    for (uint32_t i = 0; i < SIP_NF; i++) DeleteFileW(S5.path[i]);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    DWORD tl = GetTempPathW(MAX_PATH, g_tmpdir);
    if (!tl || tl >= MAX_PATH) wcscpy(g_tmpdir, L".\\");
    printf("# sweep73_oracle: 5 stateful RPC/SHReg-IStream/NtAtom-Timer-KeyedEvent/IMM/SIP-Catalog fuzzers x 200 steps"
           " = 1000 transitions\n");
    fuzz_rpc_uuid();
    fuzz_shlw_reg_stm();
    fuzz_nt_atom_ke();
    fuzz_imm_input();
    fuzz_sip_cat();
    fflush(stdout);
    return 0;
}
