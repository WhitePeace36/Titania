/*
 * sweep89_oracle.c - Sweep Pack 89: RPC-UUID-Binding/OLE-Structured-Storage-PropertySets/XmlLite-MSXML-DOM/
 *                    Shell-PIDL-ShellItem-KnownFolder/Advapi-SID-ACL-SDDL-AccessCheck Fuzzer #55
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, in memory and read-only on disk:
 *   1. fuzz.rpc_ndr   (200 steps): rpcrt4 UuidFromStringW/UuidToStringW/UuidEqual/UuidCompare/UuidIsNil/UuidHash on fixed
 *                                  and malformed strings, UuidCreateSequential/UuidCreate (version/variant facts only),
 *                                  RpcStringBindingComposeW/ParseW, RpcBindingFromStringBindingW/ToStringBindingW/Free/
 *                                  Copy/Reset/SetObject/InqObject (never connected), RpcNetworkIsProtseqValidW,
 *                                  I_RpcMapWin32Status, RpcErrorStartEnumeration, NULL and double-free misuse
 *   2. fuzz.com_stg   (200 steps): ole32 CreateILockBytesOnHGlobal + StgCreateDocfileOnILockBytes/StgOpenStorageOnILockBytes/
 *                                  StgIsStorageILockBytes, IStorage Create/Open Stream/Storage, Destroy/Rename/CopyTo/
 *                                  MoveElementTo/Commit/Revert/Stat/EnumElements/SetClass/SetStateBits, IStream I/O, and
 *                                  IPropertySetStorage Create/Open/Delete/Enum + IPropertyStorage Write/Read/DeleteMultiple,
 *                                  Write/Read/DeletePropertyNames, Enum, Commit/Revert/Stat over VT_I4/UI4/I8/LPWSTR/BSTR/
 *                                  BOOL/CLSID/FILETIME (no times logged)
 *   3. fuzz.xml_ms    (200 steps): xmllite CreateXmlWriter state machine on an HGLOBAL stream (elements, namespaces,
 *                                  attributes, text, CDATA, comments, PIs, whitespace, raw, doctype) read back through
 *                                  CreateXmlReader, reader runs over well-formed and malformed documents, and MSXML 3.0/6.0
 *                                  DOMDocument loadXML/get_xml/createNode/createXxx/appendChild/insertBefore/removeChild/
 *                                  replaceChild/baseName/text/put_text/selectNodes/selectSingleNode/setProperty, <?xml?>
 *                                  declaration edits and NULL arguments
 *   4. fuzz.sh_pidl   (200 steps): shell32 SHParseDisplayName/ILCreateFromPathW/ILClone/ILCloneFirst/ILFindLastID/
 *                                  ILRemoveLastID/ILCombine/ILIsEqual/ILIsParent/ILFindChild/ILGetSize, SHGetPathFromIDListEx,
 *                                  SHCreateItemFromParsingName/FromIDList, IShellItem GetDisplayName/GetAttributes/Compare/
 *                                  GetParent, SHGetKnownFolderPath/SHGetKnownFolderIDList/SHGetFolderPathW on system folders,
 *                                  bogus folder IDs and flags (machine-specific path parts normalised)
 *   5. fuzz.sec_auth  (200 steps): advapi32 AllocateAndInitializeSid/ConvertStringSidToSidW/ConvertSidToStringSidW/EqualSid/
 *                                  EqualPrefixSid/CopySid/GetLengthSid, InitializeAcl/AddAccess{Allowed,Denied}Ace(Ex)/GetAce/
 *                                  DeleteAce/GetAclInformation, absolute SDs (owner/group/DACL), SDDL round trips,
 *                                  MakeSelfRelativeSD/MakeAbsoluteSD, AccessCheck with ALLOW/DENY ordering and generic
 *                                  mapping on token-independent descriptors, MapGenericMask, SetEntriesInAclW
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, random UUIDs, times, user names or SIDs of the runner.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <propidl.h>
#include <accctrl.h>
#include <sddl.h>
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

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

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

#define H(x) ((unsigned long)(x))

/* COM calls go through the vtable slot; every slot is pinned against the SDK headers in the pack's checker. */
typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    o[i] = 0;
}

static void hex64(const void *p, char *o, size_t on)
{
    uint64_t x;
    memcpy(&x, p, 8);
    snprintf(o, on, "%08lX%08lX", H(x >> 32), H(x & 0xFFFFFFFFu));
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

/* The pack's only setjmp/__try loop. Step functions are reached through a pointer, so no domain setup is inlined
 * into the frame longjmp returns to. */
static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        /* volatile: live across setjmp */
        volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        fn(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* Machine-specific text (computer name, Windows directory, user profile, user name) is replaced by %PC%, %WIN%,
 * %USERPROFILE% and %USER% before it is logged; paths are lowered (Windows paths are case-insensitive). */
static WCHAR g_pc[64], g_win[MAX_PATH], g_prof[MAX_PATH], g_user[64];

static void norm_init(void)
{
    DWORD n = 64;
    if (!GetComputerNameW(g_pc, &n)) g_pc[0] = 0;
    if (!GetWindowsDirectoryW(g_win, MAX_PATH)) g_win[0] = 0;
    if (!GetEnvironmentVariableW(L"USERPROFILE", g_prof, MAX_PATH)) g_prof[0] = 0;
    if (!GetEnvironmentVariableW(L"USERNAME", g_user, 64)) g_user[0] = 0;
}

static int wprefix_ci(const WCHAR *s, const WCHAR *p)
{
    size_t i = 0;
    if (!p[0]) return 0;
    for (; p[i]; i++) {
        WCHAR x = s[i], y = p[i];
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
        if (x != y) return 0;
    }
    return (int)i;
}

static void norm_w(const WCHAR *s, int lower, char *o, size_t on)
{
    size_t k = 0;
    if (!s) { snprintf(o, on, "(null)"); return; }
    while (*s && k + 1 < on) {
        static const char *const kTag[4] = { "%USERPROFILE%", "%WIN%", "%PC%", "%USER%" };
        const WCHAR *const pre[4] = { g_prof, g_win, g_pc, g_user };
        int hit = 0;
        for (int t = 0; t < 4 && !hit; t++) {
            int n = wprefix_ci(s, pre[t]);
            if (n) {
                size_t tl = strlen(kTag[t]);
                if (k + tl + 1 >= on) { o[k] = 0; return; }
                memcpy(o + k, kTag[t], tl);
                k += tl;
                s += n;
                hit = 1;
            }
        }
        if (hit) continue;
        WCHAR ch = *s++;
        if (lower && ch >= 'A' && ch <= 'Z') ch = (WCHAR)(ch + 32);
        o[k++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
    }
    o[k] = 0;
}

/* =========================================================================
 * DOMAIN 1: rpcrt4 UUIDs, string bindings, binding handles, protocol sequences and status mapping (200 steps)
 * ========================================================================= */
/* Nothing connects: binding handles are created from string bindings and freed, never used for a call. Random and
 * sequential UUIDs are logged only as version/variant/equality facts, never as values or ordering. */
typedef RPC_STATUS SW_RPCST;
static SW_RPCST (WINAPI *p_UuidCreateSequential)(UUID *);
static SW_RPCST (WINAPI *p_UuidCreate)(UUID *);
static SW_RPCST (WINAPI *p_UuidCreateNil)(UUID *);
static SW_RPCST (WINAPI *p_UuidFromStringW)(WCHAR *, UUID *);
static SW_RPCST (WINAPI *p_UuidToStringW)(const UUID *, WCHAR **);
static int (WINAPI *p_UuidEqual)(UUID *, UUID *, SW_RPCST *);
static int (WINAPI *p_UuidCompare)(UUID *, UUID *, SW_RPCST *);
static int (WINAPI *p_UuidIsNil)(UUID *, SW_RPCST *);
static unsigned short (WINAPI *p_UuidHash)(UUID *, SW_RPCST *);
static SW_RPCST (WINAPI *p_RpcStringFreeW)(WCHAR **);
static SW_RPCST (WINAPI *p_RpcStringBindingComposeW)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **);
static SW_RPCST (WINAPI *p_RpcStringBindingParseW)(WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **);
static SW_RPCST (WINAPI *p_RpcBindingFromStringBindingW)(WCHAR *, void **);
static SW_RPCST (WINAPI *p_RpcBindingToStringBindingW)(void *, WCHAR **);
static SW_RPCST (WINAPI *p_RpcBindingFree)(void **);
static SW_RPCST (WINAPI *p_RpcBindingCopy)(void *, void **);
static SW_RPCST (WINAPI *p_RpcBindingReset)(void *);
static SW_RPCST (WINAPI *p_RpcBindingSetObject)(void *, UUID *);
static SW_RPCST (WINAPI *p_RpcBindingInqObject)(void *, UUID *);
static SW_RPCST (WINAPI *p_RpcNetworkIsProtseqValidW)(WCHAR *);
static LONG (WINAPI *p_I_RpcMapWin32Status)(SW_RPCST);
static SW_RPCST (WINAPI *p_RpcErrorStartEnumeration)(void *);
static SW_RPCST (WINAPI *p_RpcErrorEndEnumeration)(void *);
static SW_RPCST (WINAPI *p_RpcErrorGetNumberOfRecords)(void *, int *);
static void (WINAPI *p_RpcErrorClearInformation)(void);

static struct {
    UUID u[4];
    int rnd[4];           /* slot holds a random/sequential UUID: never logged by value */
    WCHAR sb[2][260];     /* composed string bindings */
    void *bh[3];          /* binding handles */
    int bhr[3];           /* the handle's object UUID came from a random slot */
} R1;

static const WCHAR *const kUuidStr[15] = {
    L"6B29FC40-CA47-1067-B31D-00DD010662DA", L"6b29fc40-ca47-1067-b31d-00dd010662da", L"{6B29FC40-CA47-1067-B31D-00DD010662DA}",
    L"00000000-0000-0000-0000-000000000000", L"6B29FC40-CA47-1067-B31D-00DD010662D", L"6B29FC40-CA47-1067-B31D-00DD010662DAX",
    L"6B29FC40CA47-1067-B31D-00DD010662DA0", L"G0000000-0000-0000-0000-000000000000", L"", NULL,
    L"ffffffff-ffff-ffff-ffff-ffffffffffff", L"12345678-9abc-def0-1234-56789abcdef0", L" 2345678-9abc-def0-1234-56789abcdef0",
    L"12345678-9ABC-DEF0-1234-56789abcdef0", L"+2345678-9abc-def0-1234-56789abcdef0",
};
static const WCHAR *const kProtseq[8] = { L"ncalrpc", L"ncacn_ip_tcp", L"ncacn_np", L"ncacn_http", L"ncadg_ip_udp", L"bogus_seq", L"", NULL };
static const WCHAR *const kNetAddr[7] = { NULL, L"", L"127.0.0.1", L"\\\\.", L"localhost", L"two words", L"[::1]" };
static const WCHAR *const kEndpt[6] = { NULL, L"", L"135", L"sw89ep", L"\\pipe\\sw89", L"ep[x]" };
static const WCHAR *const kOpts[4] = { NULL, L"", L"Security=Impersonation Dynamic False", L"a=b,c=d" };
static const WCHAR *const kRawSb[12] = {
    L"ncalrpc:[sw89ep]", L"6B29FC40-CA47-1067-B31D-00DD010662DA@ncacn_ip_tcp:127.0.0.1[135,Security=Impersonation Dynamic False]",
    L"ncacn_np:\\\\.[\\pipe\\sw89]", L"ncalrpc:", L"ncalrpc", L"@ncalrpc:", L"bad@uuid@ncalrpc:", L"ncalrpc:[unterminated", L"",
    L":[]", L"ncacn_ip_tcp:host[ep,opt=1,opt2=2]", L"xyz:addr[ep]",
};

static void uuid_desc(int slot, char *o, size_t on)
{
    const UUID *u = &R1.u[slot];
    if (R1.rnd[slot]) { snprintf(o, on, "rnd"); return; }
    snprintf(o, on, "%08lX-%04X-%04X-%02X%02X%02X%02X%02X%02X%02X%02X", H(u->Data1), u->Data2, u->Data3, u->Data4[0], u->Data4[1],
             u->Data4[2], u->Data4[3], u->Data4[4], u->Data4[5], u->Data4[6], u->Data4[7]);
}

/* Takes ownership of an rpcrt4 string: logs it normalised and frees it. */
static void rpc_str(WCHAR *s, char *o, size_t on)
{
    norm_w(s, 0, o, on);
    if (s) p_RpcStringFreeW(&s);
}

static const char *seq_st(SW_RPCST st)
{
    /* RPC_S_UUID_LOCAL_ONLY only says the runner has no usable network adapter */
    return st == RPC_S_OK || st == RPC_S_UUID_LOCAL_ONLY ? "ok" : "bad";
}

static WCHAR *sb_pick(uint32_t s)
{
    return (s % 3) < 2 ? R1.sb[s % 3] : (WCHAR *)kRawSb[(s >> 2) % 12];
}

static void rpc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int sa = (int)(a % 4), sb = (int)(b % 4);
    char s1[120], s2[120], s3[64], s4[64], s5[64];
    SW_RPCST st = 0x7777, s2t = 0x7777;
    if (op == 0) {
        uint32_t i = c % 15;
        UUID u;
        memset(&u, 0xCC, sizeof(u));
        st = p_UuidFromStringW((WCHAR *)kUuidStr[i], &u);
        if (st == RPC_S_OK) { R1.u[sa] = u; R1.rnd[sa] = 0; }
        uuid_desc(sa, s1, sizeof(s1));
        snprintf(v, vn, "fromstr:%lu>u%d:%lu:%s", H(i), sa, H(st), st == RPC_S_OK ? s1 : "-");
    } else if (op == 1) {
        WCHAR *s = NULL;
        int nul = (d & 7) == 0;
        st = p_UuidToStringW(nul ? NULL : &R1.u[sa], &s);
        size_t len = s ? wcslen(s) : 0;
        if (!nul && R1.rnd[sa]) { if (s) p_RpcStringFreeW(&s); snprintf(s1, sizeof(s1), "rnd"); }
        else rpc_str(s, s1, sizeof(s1));
        snprintf(v, vn, "tostr:u%d,n%d:%lu:%lu:%s", sa, nul, H(st), H(len), s1);
    } else if (op == 2) {
        int nul = (int)(d % 4); /* 0: both slots, 1: NULL first, 2: NULL second, 3: both NULL */
        UUID *x = (nul & 1) ? NULL : &R1.u[sa], *y = (nul & 2) ? NULL : &R1.u[sb];
        int known = !((x && R1.rnd[sa]) || (y && R1.rnd[sb])) || x == y;
        int eq = p_UuidEqual(x, y, &st);
        int cmp = p_UuidCompare(x, y, &s2t);
        SW_RPCST s3t = 0x7777, s4t = 0x7777;
        int n1 = p_UuidIsNil(x, &s3t), n2 = p_UuidIsNil(y, &s4t);
        if (known) snprintf(s1, sizeof(s1), "%d", cmp < 0 ? -1 : cmp > 0);
        else snprintf(s1, sizeof(s1), "?");
        snprintf(v, vn, "cmp:u%d,u%d,n%d:eq%d,%lu:cmp%s,%lu:nil%d,%lu,%d,%lu", sa, sb, nul, eq != 0, H(st), s1, H(s2t), n1 != 0, H(s3t),
                 n2 != 0, H(s4t));
    } else if (op == 3) {
        int nul = (d & 7) == 0;
        unsigned short hv = p_UuidHash(nul ? NULL : &R1.u[sa], &st);
        if (!nul && R1.rnd[sa]) snprintf(v, vn, "hash:u%d:%lu:rnd", sa, H(st));
        else snprintf(v, vn, "hash:u%d,n%d:%lu:%04X", sa, nul, H(st), hv);
    } else if (op == 4) {
        UUID u1, u2;
        memset(&u1, 0, sizeof(u1));
        memset(&u2, 0, sizeof(u2));
        st = p_UuidCreateSequential(&u1);
        s2t = p_UuidCreateSequential(&u2);
        SW_RPCST s3t = 0x7777;
        int nil = p_UuidIsNil(&u1, &s3t);
        R1.u[sa] = u1;
        R1.rnd[sa] = 1;
        snprintf(v, vn, "seq:u%d:%s,%s:ver%u:var%u:node%d:diff%d:nil%d", sa, seq_st(st), seq_st(s2t), (unsigned)(u1.Data3 >> 12),
                 (unsigned)(u1.Data4[0] >> 6), !memcmp(u1.Data4 + 2, u2.Data4 + 2, 6), memcmp(&u1, &u2, sizeof(u1)) != 0, nil != 0);
    } else if (op == 5) {
        UUID u;
        int nilmode = (int)(d % 3);
        memset(&u, 0xAB, sizeof(u));
        if (nilmode == 0) {
            st = p_UuidCreate(&u);
            R1.u[sa] = u;
            R1.rnd[sa] = 1;
            snprintf(v, vn, "create:u%d:%lu:ver%u:var%u", sa, H(st), (unsigned)(u.Data3 >> 12), (unsigned)(u.Data4[0] >> 6));
        } else {
            st = p_UuidCreateNil(&u);
            if (nilmode == 2) { R1.u[sa] = u; R1.rnd[sa] = 0; }
            snprintf(v, vn, "nil:u%d,%d:%lu:%08X", sa, nilmode, H(st), (unsigned)afnv(&u, sizeof(u)));
        }
    } else if (op == 6) {
        int slot = (int)(d & 1);
        uint32_t pi = c % 8, ni = (c >> 3) % 7, ei = (c >> 6) % 6, oi = (c >> 9) % 4, ui = (d >> 1) % 3;
        WCHAR *obj = NULL, *out = NULL;
        if (ui == 1) obj = (WCHAR *)kUuidStr[0];
        else if (ui == 2) obj = (WCHAR *)kUuidStr[7];
        st = p_RpcStringBindingComposeW(obj, (WCHAR *)kProtseq[pi], (WCHAR *)kNetAddr[ni], (WCHAR *)kEndpt[ei], (WCHAR *)kOpts[oi],
                                        (d & 8) ? NULL : &out);
        R1.sb[slot][0] = 0;
        if (out) { wcsncpy(R1.sb[slot], out, 259); R1.sb[slot][259] = 0; }
        rpc_str(out, s1, sizeof(s1));
        snprintf(v, vn, "compose:%lu,%lu,%lu,%lu,%lu,%lu,o%d>sb%d:%lu:%s", H(ui), H(pi), H(ni), H(ei), H(oi), H((d >> 3) & 1),
                 !(d & 8), slot, H(st), s1);
    } else if (op == 7) {
        WCHAR *sbs = sb_pick(c);
        WCHAR *po = NULL, *pp = NULL, *pn = NULL, *pe = NULL, *pt = NULL;
        int mask = (int)(d % 32);
        st = p_RpcStringBindingParseW(sbs, (mask & 1) ? &po : NULL, (mask & 2) ? &pp : NULL, (mask & 4) ? &pn : NULL,
                                      (mask & 8) ? &pe : NULL, (mask & 16) ? &pt : NULL);
        rpc_str(po, s1, 48);
        rpc_str(pp, s2, 32);
        rpc_str(pn, s3, sizeof(s3));
        rpc_str(pe, s4, sizeof(s4));
        rpc_str(pt, s5, sizeof(s5));
        snprintf(v, vn, "parse:%lu,m%d:%lu:%s|%s|%s|%s|%s", H(c % 3 < 2 ? c % 3 : 2 + (c >> 2) % 12), mask, H(st), s1, s2, s3, s4, s5);
    } else if (op == 8) {
        int h = (int)(d % 3);
        WCHAR *sbs = (c & 0x400) ? NULL : sb_pick(c);
        if (R1.bh[h]) p_RpcBindingFree(&R1.bh[h]);
        R1.bh[h] = NULL;
        st = p_RpcBindingFromStringBindingW(sbs, &R1.bh[h]);
        if (st != RPC_S_OK) R1.bh[h] = NULL;
        R1.bhr[h] = 0;
        snprintf(v, vn, "fromsb:%lu>h%d:%lu:%d", H(sbs ? (c % 3 < 2 ? c % 3 : 2 + (c >> 2) % 12) : 99), h, H(st), R1.bh[h] != NULL);
    } else if (op == 9) {
        int h = (int)(d % 3);
        WCHAR *s = NULL;
        st = p_RpcBindingToStringBindingW(R1.bh[h], &s);
        if (R1.bhr[h] && s) { snprintf(s1, sizeof(s1), "rnd,%lu", H(wcslen(s))); p_RpcStringFreeW(&s); }
        else rpc_str(s, s1, sizeof(s1));
        snprintf(v, vn, "tosb:h%d,%d:%lu:%s", h, R1.bh[h] != NULL, H(st), s1);
    } else if (op == 10) {
        int h = (int)(d % 3);
        int had = R1.bh[h] != NULL;
        st = p_RpcBindingFree(&R1.bh[h]);
        snprintf(v, vn, "free:h%d,%d:%lu:%d", h, had, H(st), R1.bh[h] != NULL);
        R1.bh[h] = NULL;
    } else if (op == 11) {
        uint32_t pi = c % 8;
        st = p_RpcNetworkIsProtseqValidW((WCHAR *)kProtseq[pi]);
        snprintf(v, vn, "protseq:%lu:%lu", H(pi), H(st));
    } else if (op == 12) {
        static const DWORD kSt[14] = { 0, 5, 8, 87, 1702, 1717, 1722, 1726, 1753, 1818, 0xC0000005u, 12345, 0xFFFFFFFFu, 0x6BF };
        uint32_t i = c % 14;
        LONG r = p_I_RpcMapWin32Status((SW_RPCST)kSt[i]);
        snprintf(v, vn, "map:%lX:%08lX", H(kSt[i]), H(r));
    } else if (op == 13) {
        void *eh[8];
        int nrec = -1;
        memset(eh, 0, sizeof(eh));
        if (d & 1) p_RpcErrorClearInformation();
        st = p_RpcErrorStartEnumeration(eh);
        if (st == RPC_S_OK) {
            s2t = p_RpcErrorGetNumberOfRecords(eh, &nrec);
            p_RpcErrorEndEnumeration(eh);
        }
        snprintf(v, vn, "errenum:c%lu:%lu:%lu:%d", H(d & 1), H(st), H(s2t), st == RPC_S_OK ? nrec : -1);
    } else if (op == 14) {
        int h = (int)(d % 3), k = (int)(c % 4);
        UUID out;
        memset(&out, 0xCC, sizeof(out));
        if (k == 0) {
            st = p_RpcBindingSetObject(R1.bh[h], (c & 0x10) ? NULL : &R1.u[sa]);
            if (st == RPC_S_OK) R1.bhr[h] = !(c & 0x10) && R1.rnd[sa];
            snprintf(s1, sizeof(s1), "set");
        } else if (k == 1) {
            st = p_RpcBindingInqObject(R1.bh[h], &out);
            if (st != RPC_S_OK) snprintf(s1, sizeof(s1), "-");
            else if (R1.bhr[h]) snprintf(s1, sizeof(s1), "rnd");
            else snprintf(s1, sizeof(s1), "%08X", (unsigned)afnv(&out, sizeof(out)));
        } else if (k == 2) {
            int dst = (h + 1) % 3;
            if (R1.bh[dst]) p_RpcBindingFree(&R1.bh[dst]);
            R1.bh[dst] = NULL;
            st = p_RpcBindingCopy(R1.bh[h], &R1.bh[dst]);
            if (st != RPC_S_OK) R1.bh[dst] = NULL;
            R1.bhr[dst] = R1.bhr[h];
            snprintf(s1, sizeof(s1), "copy>h%d,%d", dst, R1.bh[dst] != NULL);
        } else {
            st = p_RpcBindingReset(R1.bh[h]);
            snprintf(s1, sizeof(s1), "reset");
        }
        snprintf(v, vn, "bobj:h%d,%d,u%d:%s:%lu", h, R1.bh[h] != NULL, sa, s1, H(st));
    } else {
        /* string free of a NULL string, and free of a NULL handle variable */
        WCHAR *s = NULL;
        void *hnull = NULL;
        st = p_RpcStringFreeW(&s);
        s2t = p_RpcBindingFree(&hnull);
        SW_RPCST s3t = p_RpcBindingToStringBindingW(NULL, &s);
        rpc_str(s, s1, sizeof(s1));
        snprintf(v, vn, "nullfree:%lu:%lu:%lu:%s", H(st), H(s2t), H(s3t), s1);
    }
}

static void fuzz_rpc_ndr(void)
{
    const uint64_t seed = 0x8901A1E0C0DE0001ULL;
    HMODULE m = LoadLibraryA("rpcrt4.dll");
    int ok;
    LOAD(m, UuidCreateSequential); LOAD(m, UuidCreate); LOAD(m, UuidCreateNil); LOAD(m, UuidFromStringW); LOAD(m, UuidToStringW);
    LOAD(m, UuidEqual); LOAD(m, UuidCompare); LOAD(m, UuidIsNil); LOAD(m, UuidHash); LOAD(m, RpcStringFreeW);
    LOAD(m, RpcStringBindingComposeW); LOAD(m, RpcStringBindingParseW); LOAD(m, RpcBindingFromStringBindingW);
    LOAD(m, RpcBindingToStringBindingW); LOAD(m, RpcBindingFree); LOAD(m, RpcBindingCopy); LOAD(m, RpcBindingReset);
    LOAD(m, RpcBindingSetObject); LOAD(m, RpcBindingInqObject); LOAD(m, RpcNetworkIsProtseqValidW); LOAD(m, I_RpcMapWin32Status);
    LOAD(m, RpcErrorStartEnumeration); LOAD(m, RpcErrorEndEnumeration); LOAD(m, RpcErrorGetNumberOfRecords);
    LOAD(m, RpcErrorClearInformation);
    ok = p_UuidCreateSequential && p_UuidCreate && p_UuidCreateNil && p_UuidFromStringW && p_UuidToStringW && p_UuidEqual &&
         p_UuidCompare && p_UuidIsNil && p_UuidHash && p_RpcStringFreeW && p_RpcStringBindingComposeW && p_RpcStringBindingParseW &&
         p_RpcBindingFromStringBindingW && p_RpcBindingToStringBindingW && p_RpcBindingFree && p_RpcBindingCopy && p_RpcBindingReset &&
         p_RpcBindingSetObject && p_RpcBindingInqObject && p_RpcNetworkIsProtseqValidW && p_I_RpcMapWin32Status &&
         p_RpcErrorStartEnumeration && p_RpcErrorEndEnumeration && p_RpcErrorGetNumberOfRecords && p_RpcErrorClearInformation;
    memset(&R1, 0, sizeof(R1));
    run_domain("rpc_ndr", seed, 16, ok, m ? "noapi" : "nodll", rpc_step);
    for (int i = 0; i < 3; i++) if (R1.bh[i]) p_RpcBindingFree(&R1.bh[i]);
}

/* =========================================================================
 * DOMAIN 2: ole32 structured storage and property sets on an HGLOBAL ILockBytes (200 steps)
 * ========================================================================= */
/* Everything lives in memory. STATSTG / STATPROPSETSTG times and the OS version are never logged; FILETIME property
 * values are logged only as a hash of what was read back. */
static const GUID SW_IID_IStorage = { 0x0000000B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_IPropSetStg = { 0x0000013A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kFmtid[5] = {
    { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } }, /* SummaryInformation */
    { 0xD5CDD502, 0x2E9C, 0x101B, { 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE } }, /* DocSummaryInformation */
    { 0xD5CDD505, 0x2E9C, 0x101B, { 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE } }, /* UserDefinedProperties */
    { 0x12345678, 0x9ABC, 0xDEF0, { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 } },
    { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } },
};

/* PROPVARIANT / PROPSPEC overlays (vt + 3 reserved WORDs + payload) so no nameless-union access is needed */
typedef struct { USHORT vt, r1, r2, r3; union { LONG l; ULONG ul; LONGLONG ll; SHORT s; VARIANT_BOOL b; WCHAR *w; BSTR bs; GUID *g;
    FILETIME ft; void *p[2]; } u; } SW_PV;
typedef struct { ULONG kind; union { PROPID id; WCHAR *name; } u; } SW_PSPEC;
typedef char sw_assert_pv[sizeof(SW_PV) == sizeof(PROPVARIANT) ? 1 : -1];
typedef char sw_assert_ps[sizeof(SW_PSPEC) == sizeof(PROPSPEC) ? 1 : -1];

static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CreateILockBytesOnHGlobal)(HGLOBAL, BOOL, void **);
static HRESULT (WINAPI *p_StgCreateDocfileOnILockBytes)(void *, DWORD, DWORD, void **);
static HRESULT (WINAPI *p_StgOpenStorageOnILockBytes)(void *, void *, DWORD, WCHAR **, DWORD, void **);
static HRESULT (WINAPI *p_StgIsStorageILockBytes)(void *);
static HRESULT (WINAPI *p_PropVariantClear)(SW_PV *);
static void (WINAPI *p_CoTaskMemFree)(void *);
static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);
static void (WINAPI *p_SysFreeString)(BSTR);

typedef HRESULT (STDMETHODCALLTYPE *PFN_StgCreate)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmOpen)(void *, const WCHAR *, void *, DWORD, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgOpen)(void *, const WCHAR *, void *, DWORD, WCHAR **, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgCopyTo)(void *, DWORD, const GUID *, WCHAR **, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgMove)(void *, const WCHAR *, void *, const WCHAR *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Dw)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_V0)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgEnum)(void *, DWORD, void *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W)(void *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WW)(void *, const WCHAR *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Guid)(void *, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwDw)(void *, DWORD, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Stat)(void *, STATSTG *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EnumStg)(void *, ULONG, STATSTG *, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SRd)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SWr)(void *, const void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SSize)(void *, ULARGE_INTEGER);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PssCreate)(void *, const GUID *, const GUID *, DWORD, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PssOpen)(void *, const GUID *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Out1)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsRead)(void *, ULONG, const SW_PSPEC *, SW_PV *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsWrite)(void *, ULONG, const SW_PSPEC *, const SW_PV *, PROPID);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsDel)(void *, ULONG, const SW_PSPEC *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsRdNames)(void *, ULONG, const PROPID *, WCHAR **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsWrNames)(void *, ULONG, const PROPID *, WCHAR *const *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsDelNames)(void *, ULONG, const PROPID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsStat)(void *, STATPROPSETSTG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EnumPs)(void *, ULONG, STATPROPSTG *, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EnumPss)(void *, ULONG, STATPROPSETSTG *, ULONG *);

/* IStorage */
enum { STG_CreateStream = 3, STG_OpenStream, STG_CreateStorage, STG_OpenStorage, STG_CopyTo, STG_MoveElementTo, STG_Commit, STG_Revert,
       STG_EnumElements, STG_DestroyElement, STG_RenameElement, STG_SetElementTimes, STG_SetClass, STG_SetStateBits, STG_Stat };
/* IStream */
enum { STM_Read = 3, STM_Write, STM_Seek, STM_SetSize, STM_CopyTo, STM_Commit, STM_Revert, STM_LockRegion, STM_UnlockRegion, STM_Stat };
/* IPropertySetStorage / IPropertyStorage */
enum { PSS_Create = 3, PSS_Open, PSS_Delete, PSS_Enum };
enum { PS_ReadMultiple = 3, PS_WriteMultiple, PS_DeleteMultiple, PS_ReadPropertyNames, PS_WritePropertyNames, PS_DeletePropertyNames,
       PS_Commit, PS_Revert, PS_Enum, PS_SetTimes, PS_SetClass, PS_Stat };

static struct {
    void *lb, *root, *sub, *stm, *ps;
} C2;

static const WCHAR kLongName[33] = L"abcdefghijklmnopqrstuvwxyz012345";
static const WCHAR *const kStgName[10] = { L"Contents", L"contents", L"a", L"Stream 2", L"bad!name", L"x/y", L"", kLongName,
                                           kLongName + 1, L"Sub" };
static const DWORD kStgMode[6] = { STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                   STGM_READ | STGM_SHARE_EXCLUSIVE, STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE,
                                   STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0xFFFF };

static void stg_release(void)
{
    com_clear(&C2.ps);
    com_clear(&C2.stm);
    com_clear(&C2.sub);
    com_clear(&C2.root);
}

static void *stg_pick(uint32_t s) { return (s & 1) && C2.sub ? C2.sub : C2.root; }

static void stat_desc(void *o, int kind, DWORD flag, char *s, size_t sn)
{
    STATSTG st;
    char nm[48];
    memset(&st, 0, sizeof(st));
    HRESULT hr = kind ? VCALL(o, STM_Stat, PFN_Stat)(o, &st, flag) : VCALL(o, STG_Stat, PFN_Stat)(o, &st, flag);
    w2a(st.pwcsName, 40, nm, sizeof(nm));
    if (st.pwcsName) p_CoTaskMemFree(st.pwcsName);
    snprintf(s, sn, "%08lX:%s,%d,t%lu,sz%lu,m%lX,c%08X,b%lX", H(hr), nm, st.pwcsName != NULL, H(st.type), H(st.cbSize.LowPart),
             H(st.grfMode), (unsigned)afnv(&st.clsid, sizeof(GUID)), H(st.grfStateBits));
}

static void enum_desc(void *o, char *s, size_t sn)
{
    void *e = NULL;
    HRESULT hr = VCALL(o, STG_EnumElements, PFN_StgEnum)(o, 0, NULL, 0, &e);
    uint32_t h = 2166136261u;
    int n = 0;
    char first[64] = "";
    if (SUCCEEDED(hr) && e) {
        STATSTG st;
        ULONG got = 0;
        while (n < 64 && VCALL(e, 3, PFN_EnumStg)(e, 1, &st, &got) == S_OK && got == 1) {
            char nm[40];
            w2a(st.pwcsName, 32, nm, sizeof(nm));
            h = fnv_acc(h, nm, strlen(nm) + 1);
            h = fnv_acc(h, &st.type, sizeof(st.type));
            h = fnv_acc(h, &st.cbSize.LowPart, 4);
            if (n < 3 && strlen(first) + strlen(nm) + 2 < sizeof(first)) { strcat(first, nm); strcat(first, ","); }
            if (st.pwcsName) p_CoTaskMemFree(st.pwcsName);
            n++;
        }
        com_rel(e);
    }
    snprintf(s, sn, "%08lX:%d:%08X:%s", H(hr), n, (unsigned)h, first);
}

static void *pss_get(void)
{
    void *pss = NULL;
    if (!C2.root || FAILED(VCALL(C2.root, 0, PFN_QI)(C2.root, &SW_IID_IPropSetStg, &pss))) return NULL;
    return pss;
}

static const GUID kClsVal = { 0x0002CE02, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const WCHAR *const kPropName[6] = { L"Alpha", L"beta", L"ALPHA", L"", L"name with spaces", L"\x00e9t\x00e9" };
static const PROPID kPropId[8] = { 2, 3, 0x10, 0x1000, 0x7FFFFFFF, 0, 1, 0x80000000u };
static const VARTYPE kPropVt[10] = { VT_I4, VT_UI4, VT_I8, VT_LPWSTR, VT_BSTR, VT_BOOL, VT_CLSID, VT_FILETIME, VT_I2, VT_EMPTY };

static void spec_make(SW_PSPEC *ps, uint32_t s)
{
    memset(ps, 0, sizeof(*ps));
    if (s & 1) { ps->kind = PRSPEC_LPWSTR; ps->u.name = (WCHAR *)kPropName[(s >> 1) % 6]; }
    else { ps->kind = PRSPEC_PROPID; ps->u.id = kPropId[(s >> 1) % 8]; }
}

static void pv_make(SW_PV *pv, uint32_t s, BSTR *bs, GUID *g)
{
    memset(pv, 0, sizeof(*pv));
    pv->vt = kPropVt[s % 10];
    switch (pv->vt) {
    case VT_I4: pv->u.l = (LONG)(s * 977u) - 30000; break;
    case VT_UI4: pv->u.ul = s * 0x10001u; break;
    case VT_I8: pv->u.ll = (LONGLONG)s * -1000000007LL; break;
    case VT_LPWSTR: pv->u.w = (WCHAR *)kPropName[(s >> 4) % 6]; break;
    case VT_BSTR: *bs = p_SysAllocString(kPropName[(s >> 4) % 6]); pv->u.bs = *bs; break;
    case VT_BOOL: pv->u.b = (s & 16) ? VARIANT_TRUE : VARIANT_FALSE; break;
    case VT_CLSID: *g = kClsVal; g->Data2 = (USHORT)s; pv->u.g = g; break;
    case VT_FILETIME: pv->u.ft.dwLowDateTime = 0x12345678u ^ s; pv->u.ft.dwHighDateTime = 0x01D00000u; break;
    case VT_I2: pv->u.s = (SHORT)((s & 16) ? 1200 : 1252); break;
    default: break;
    }
}

static void pv_desc(const SW_PV *pv, char *o, size_t on)
{
    char t[48];
    switch (pv->vt) {
    case VT_I4: snprintf(o, on, "i4=%ld", (long)pv->u.l); break;
    case VT_UI4: snprintf(o, on, "u4=%lu", H(pv->u.ul)); break;
    case VT_I8: hex64(&pv->u.ll, t, sizeof(t)); snprintf(o, on, "i8=%s", t); break;
    case VT_I2: snprintf(o, on, "i2=%d", pv->u.s); break;
    case VT_LPWSTR: w2a(pv->u.w, 40, t, sizeof(t)); snprintf(o, on, "w=%s", t); break;
    case VT_LPSTR: snprintf(o, on, "a=%.40s", pv->u.p[0] ? (const char *)pv->u.p[0] : "(null)"); break;
    case VT_BSTR: w2a(pv->u.bs, 40, t, sizeof(t)); snprintf(o, on, "b=%s", t); break;
    case VT_BOOL: snprintf(o, on, "bool=%d", pv->u.b); break;
    case VT_CLSID: snprintf(o, on, "clsid=%08X", pv->u.g ? (unsigned)afnv(pv->u.g, sizeof(GUID)) : 0u); break;
    case VT_FILETIME: snprintf(o, on, "ft#%08X", (unsigned)afnv(&pv->u.ft, sizeof(FILETIME))); break;
    default: snprintf(o, on, "vt%X", pv->vt); break;
    }
}

/* Ops on a property storage need one: open or create the custom set (simple or non-simple by d) first. */
static int ps_auto(uint32_t d)
{
    void *pss = pss_get();
    if (!pss) return 0;
    if (FAILED(VCALL(pss, PSS_Open, PFN_PssOpen)(pss, &kFmtid[3], STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &C2.ps))) {
        C2.ps = NULL;
        if (FAILED(VCALL(pss, PSS_Create, PFN_PssCreate)(pss, &kFmtid[3], NULL, (d >> 8) & 1 ? PROPSETFLAG_NONSIMPLE : PROPSETFLAG_DEFAULT,
                                                         STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &C2.ps)))
            C2.ps = NULL;
    }
    com_rel(pss);
    return C2.ps != NULL;
}

static void stg_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    HRESULT hr = E_UNEXPECTED, h2 = E_UNEXPECTED;
    char s1[160], s2[96];
    if (!C2.root && op >= 2 && op != 9) op = 0; /* nothing to work on yet */
    if (op == 0) {
        static const DWORD kNew[6] = { STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                       STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED,
                                       STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_WRITE, STGM_CREATE | STGM_READ | STGM_SHARE_EXCLUSIVE,
                                       STGM_READWRITE | STGM_SHARE_EXCLUSIVE, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_SIMPLE };
        uint32_t m = c % 6;
        stg_release();
        com_clear(&C2.lb);
        hr = p_CreateILockBytesOnHGlobal(NULL, TRUE, &C2.lb);
        HRESULT before = C2.lb ? p_StgIsStorageILockBytes(C2.lb) : E_POINTER;
        if (C2.lb) h2 = p_StgCreateDocfileOnILockBytes(C2.lb, kNew[m], 0, &C2.root);
        if (FAILED(h2)) C2.root = NULL;
        HRESULT after = C2.lb ? p_StgIsStorageILockBytes(C2.lb) : E_POINTER;
        snprintf(v, vn, "new:%lu:%08lX:%08lX:%08lX:%08lX:%d", H(m), H(hr), H(before), H(h2), H(after), C2.root != NULL);
    } else if (op == 1) {
        static const DWORD kOpen[5] = { STGM_READWRITE | STGM_SHARE_EXCLUSIVE, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED,
                                        STGM_READ | STGM_SHARE_DENY_WRITE, STGM_READ | STGM_SHARE_EXCLUSIVE, 0xFFFF };
        uint32_t m = c % 5;
        if (C2.root) h2 = VCALL(C2.root, STG_Commit, PFN_Dw)(C2.root, STGC_DEFAULT);
        stg_release();
        hr = C2.lb ? p_StgOpenStorageOnILockBytes(C2.lb, NULL, kOpen[m], NULL, 0, &C2.root) : E_POINTER;
        if (FAILED(hr)) C2.root = NULL;
        if (C2.root) enum_desc(C2.root, s1, sizeof(s1));
        snprintf(v, vn, "reopen:%lu:c%08lX:%08lX:%s", H(m), H(h2), H(hr), C2.root ? s1 : "-");
    } else if (op == 2 || op == 3) {
        void *p = stg_pick(b);
        uint32_t ni = a % 10, mi = c % 6;
        com_clear(&C2.stm);
        if (op == 2) hr = VCALL(p, STG_CreateStream, PFN_StgCreate)(p, kStgName[ni], kStgMode[mi], 0, 0, &C2.stm);
        else hr = VCALL(p, STG_OpenStream, PFN_StmOpen)(p, kStgName[ni], NULL, kStgMode[mi] & ~(DWORD)STGM_CREATE, 0, &C2.stm);
        if (FAILED(hr)) C2.stm = NULL;
        snprintf(v, vn, "%s:%s,%lu,%lu:%08lX:%d", op == 2 ? "cstm" : "ostm", p == C2.root ? "root" : "sub", H(ni), H(mi), H(hr),
                 C2.stm != NULL);
    } else if (op == 4) {
        BYTE buf[600];
        ULONG n = 0;
        ULARGE_INTEGER pos;
        LARGE_INTEGER mv;
        int k = (int)(c % 5);
        pos.QuadPart = 0;
        if (!C2.stm) { snprintf(v, vn, "stmio:nostm"); return; }
        if (k == 0) {
            uint32_t len = (a % 4) == 3 ? 513 : a % 97;
            for (uint32_t i = 0; i < len; i++) buf[i] = (BYTE)(i * 7 + b);
            hr = VCALL(C2.stm, STM_Write, PFN_SWr)(C2.stm, buf, len, &n);
            snprintf(s1, sizeof(s1), "w%lu", H(len));
        } else if (k == 1) {
            static const DWORD kOrg[4] = { STREAM_SEEK_SET, STREAM_SEEK_CUR, STREAM_SEEK_END, 7 };
            static const LONG kOff[6] = { 0, 5, -3, 100, -1000, 4096 };
            mv.QuadPart = kOff[a % 6];
            hr = VCALL(C2.stm, STM_Seek, PFN_SSeek)(C2.stm, mv, kOrg[b % 4], &pos);
            snprintf(s1, sizeof(s1), "seek%ld,%lu", (long)kOff[a % 6], H(kOrg[b % 4]));
        } else if (k == 2) {
            ULONG want = (a % 3) == 2 ? 600 : a % 64;
            memset(buf, 0, sizeof(buf));
            hr = VCALL(C2.stm, STM_Read, PFN_SRd)(C2.stm, buf, want, &n);
            snprintf(s1, sizeof(s1), "r%lu#%08X", H(want), (unsigned)afnv(buf, n));
        } else if (k == 3) {
            static const ULONG kSz[5] = { 0, 1, 100, 4095, 70000 };
            ULARGE_INTEGER sz;
            sz.QuadPart = kSz[a % 5];
            hr = VCALL(C2.stm, STM_SetSize, PFN_SSize)(C2.stm, sz);
            snprintf(s1, sizeof(s1), "size%lu", H(kSz[a % 5]));
        } else {
            stat_desc(C2.stm, 1, (a & 1) ? STATFLAG_NONAME : STATFLAG_DEFAULT, s1, sizeof(s1));
            hr = S_OK;
        }
        mv.QuadPart = 0;
        h2 = VCALL(C2.stm, STM_Seek, PFN_SSeek)(C2.stm, mv, STREAM_SEEK_CUR, &pos);
        snprintf(v, vn, "stmio:%s:%08lX:n%lu:%08lX:p%lu", s1, H(hr), H(n), H(h2), H(pos.LowPart));
    } else if (op == 5 || op == 6) {
        void *p = stg_pick(b), *ns = NULL;
        uint32_t ni = (a & 3) == 3 ? 9 : a % 10, mi = c % 6;
        if (op == 5) hr = VCALL(p, STG_CreateStorage, PFN_StgCreate)(p, kStgName[ni], kStgMode[mi], 0, 0, &ns);
        else hr = VCALL(p, STG_OpenStorage, PFN_StgOpen)(p, kStgName[ni], NULL, kStgMode[mi] & ~(DWORD)STGM_CREATE, NULL, 0, &ns);
        if (FAILED(hr)) ns = NULL;
        if (ns) {
            if (p == C2.sub) com_clear(&C2.stm); /* the stream may live in the storage being replaced */
            com_rel(C2.sub);
            C2.sub = ns;
        }
        snprintf(v, vn, "%s:%s,%lu,%lu:%08lX:%d", op == 5 ? "cstg" : "ostg", p == C2.root ? "root" : "sub", H(ni), H(mi), H(hr), ns != NULL);
    } else if (op == 7) {
        void *p = stg_pick(b);
        uint32_t ni = (a & 3) == 3 ? 9 : a % 10;
        hr = VCALL(p, STG_DestroyElement, PFN_W)(p, (d & 15) == 0 ? NULL : kStgName[ni]);
        snprintf(v, vn, "destroy:%s,%lu,n%d:%08lX", p == C2.root ? "root" : "sub", H(ni), (d & 15) == 0, H(hr));
    } else if (op == 8) {
        void *p = stg_pick(b);
        uint32_t oi = (a & 3) == 3 ? 9 : a % 10, ni = c % 10;
        hr = VCALL(p, STG_RenameElement, PFN_WW)(p, kStgName[oi], kStgName[ni]);
        snprintf(v, vn, "rename:%s,%lu>%lu:%08lX", p == C2.root ? "root" : "sub", H(oi), H(ni), H(hr));
    } else if (op == 9) {
        void *lb = NULL, *dst = NULL;
        static const WCHAR *snb_names[3] = { L"Contents", L"Sub", NULL };
        int mode = (int)(c % 4);
        if (!C2.root) { snprintf(v, vn, "copyto:noroot"); return; }
        hr = p_CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        if (lb) hr = p_StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &dst);
        if (dst) {
            void *src = stg_pick(b);
            if (mode == 0) h2 = VCALL(src, STG_CopyTo, PFN_StgCopyTo)(src, 0, NULL, NULL, dst);
            else if (mode == 1) h2 = VCALL(src, STG_CopyTo, PFN_StgCopyTo)(src, 1, &SW_IID_IStorage, NULL, dst);
            else if (mode == 2) h2 = VCALL(src, STG_CopyTo, PFN_StgCopyTo)(src, 0, NULL, (WCHAR **)snb_names, dst);
            else h2 = VCALL(src, STG_CopyTo, PFN_StgCopyTo)(src, 0, NULL, NULL, src);
            enum_desc(dst, s1, sizeof(s1));
        } else snprintf(s1, sizeof(s1), "-");
        com_rel(dst);
        com_rel(lb);
        snprintf(v, vn, "copyto:%d,%s:%08lX:%08lX:%s", mode, stg_pick(b) == C2.root ? "root" : "sub", H(hr), H(h2), s1);
    } else if (op == 10) {
        static const DWORD kMv[3] = { STGMOVE_MOVE, STGMOVE_COPY, 7 };
        uint32_t ni = a % 10, nn = c % 10;
        void *dst = (b & 1) && C2.sub ? C2.sub : C2.root;
        hr = VCALL(C2.root, STG_MoveElementTo, PFN_StgMove)(C2.root, kStgName[ni], dst, kStgName[nn], kMv[d % 3]);
        snprintf(v, vn, "move:%lu>%s,%lu,%lu:%08lX", H(ni), dst == C2.root ? "root" : "sub", H(nn), H(kMv[d % 3]), H(hr));
    } else if (op == 11) {
        static const DWORD kCm[5] = { STGC_DEFAULT, STGC_OVERWRITE, STGC_ONLYIFCURRENT, STGC_DANGEROUSLYCOMMITMERELYTODISKCACHE, 0x100 };
        void *p = stg_pick(b);
        int rev = (c & 3) == 3;
        hr = rev ? VCALL(p, STG_Revert, PFN_V0)(p) : VCALL(p, STG_Commit, PFN_Dw)(p, kCm[a % 5]);
        enum_desc(p, s1, sizeof(s1));
        snprintf(v, vn, "%s:%s,%lu:%08lX:%s", rev ? "revert" : "commit", p == C2.root ? "root" : "sub", H(rev ? 0 : kCm[a % 5]), H(hr), s1);
    } else if (op == 12) {
        static const DWORD kSf[3] = { STATFLAG_DEFAULT, STATFLAG_NONAME, 2 };
        int which = (int)(b % 3);
        void *o = which == 2 ? C2.stm : which == 1 ? C2.sub : C2.root;
        if (!o) { snprintf(v, vn, "stat:%d:none", which); return; }
        stat_desc(o, which == 2, kSf[a % 3], s1, sizeof(s1));
        snprintf(v, vn, "stat:%d,%lu:%s", which, H(kSf[a % 3]), s1);
    } else if (op == 13) {
        void *p = stg_pick(b);
        enum_desc(p, s1, sizeof(s1));
        snprintf(v, vn, "enum:%s:%s", p == C2.root ? "root" : "sub", s1);
    } else if (op == 14) {
        void *p = stg_pick(b);
        GUID g = kClsVal;
        g.Data1 = a;
        hr = VCALL(p, STG_SetClass, PFN_Guid)(p, (c & 7) == 0 ? &kFmtid[4] : &g);
        h2 = VCALL(p, STG_SetStateBits, PFN_DwDw)(p, c * 0x10001u, (d & 1) ? 0xFFFFFFFFu : 0xFFu);
        stat_desc(p, 0, STATFLAG_NONAME, s1, sizeof(s1));
        snprintf(v, vn, "class:%s:%08lX:%08lX:%s", p == C2.root ? "root" : "sub", H(hr), H(h2), s1);
    } else if (op >= 15 && op <= 18) {
        static const DWORD kPsf[5] = { PROPSETFLAG_DEFAULT, PROPSETFLAG_NONSIMPLE, PROPSETFLAG_ANSI, PROPSETFLAG_CASE_SENSITIVE, 0x80 };
        static const DWORD kPsm[4] = { STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                       STGM_READ | STGM_SHARE_EXCLUSIVE, STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE };
        void *pss = pss_get();
        uint32_t fi = a % 5;
        if (!pss) { snprintf(v, vn, "pss:%lu:nopss", H(op)); return; }
        if (op == 15) {
            com_clear(&C2.ps);
            hr = VCALL(pss, PSS_Create, PFN_PssCreate)(pss, &kFmtid[fi], (b & 1) ? &kClsVal : NULL, kPsf[c % 5], kPsm[d % 4], &C2.ps);
            if (FAILED(hr)) C2.ps = NULL;
            snprintf(v, vn, "pscreate:%lu,%lu,%lu,%lu:%08lX:%d", H(fi), H(b & 1), H(kPsf[c % 5]), H(d % 4), H(hr), C2.ps != NULL);
        } else if (op == 16) {
            com_clear(&C2.ps);
            hr = VCALL(pss, PSS_Open, PFN_PssOpen)(pss, &kFmtid[fi], kPsm[d % 4] & ~(DWORD)STGM_CREATE, &C2.ps);
            if (FAILED(hr)) C2.ps = NULL;
            snprintf(v, vn, "psopen:%lu,%lu:%08lX:%d", H(fi), H(d % 4), H(hr), C2.ps != NULL);
        } else if (op == 17) {
            if (b & 1) com_clear(&C2.ps);
            hr = VCALL(pss, PSS_Delete, PFN_Guid)(pss, &kFmtid[fi]);
            snprintf(v, vn, "psdel:%lu,%lu:%08lX", H(fi), H(b & 1), H(hr));
        } else {
            void *e = NULL;
            uint32_t h = 2166136261u;
            int n = 0;
            hr = VCALL(pss, PSS_Enum, PFN_Out1)(pss, &e);
            if (SUCCEEDED(hr) && e) {
                STATPROPSETSTG st;
                ULONG got = 0;
                while (n < 16 && VCALL(e, 3, PFN_EnumPss)(e, 1, &st, &got) == S_OK && got == 1) {
                    h = fnv_acc(h, &st.fmtid, sizeof(GUID));
                    h = fnv_acc(h, &st.clsid, sizeof(GUID));
                    h = fnv_acc(h, &st.grfFlags, sizeof(DWORD));
                    n++;
                }
                com_rel(e);
            }
            snprintf(v, vn, "psenum:%08lX:%d:%08X", H(hr), n, (unsigned)h);
        }
        com_rel(pss);
    } else if (!C2.ps && !ps_auto(d)) {
        snprintf(v, vn, "ps:%lu:nops", H(op));
    } else if (op == 19) {
        SW_PSPEC sp[3];
        SW_PV pv[3];
        BSTR bs[3] = { NULL, NULL, NULL };
        GUID g[3];
        static const PROPID kFirst[3] = { 0x1000, 2, 1 };
        int n = 1 + (int)(a % 3);
        for (int i = 0; i < n; i++) {
            spec_make(&sp[i], (b >> (i * 5)) & 0x1F);
            pv_make(&pv[i], (c >> (i * 5)) ^ d, &bs[i], &g[i]);
        }
        hr = VCALL(C2.ps, PS_WriteMultiple, PFN_PsWrite)(C2.ps, (ULONG)n, sp, pv, kFirst[d % 3]);
        for (int i = 0; i < n; i++) if (bs[i]) p_SysFreeString(bs[i]);
        snprintf(v, vn, "write:%d,%lu,%lu,%lu,%lX:%08lX", n, H(b & 0x7FFF), H(c & 0x7FFF), H(d & 0xFFFF), H(kFirst[d % 3]), H(hr));
    } else if (op == 20) {
        SW_PSPEC sp[3];
        SW_PV pv[3];
        int n = 1 + (int)(a % 3);
        memset(pv, 0, sizeof(pv));
        for (int i = 0; i < n; i++) spec_make(&sp[i], (b >> (i * 5)) & 0x1F);
        hr = VCALL(C2.ps, PS_ReadMultiple, PFN_PsRead)(C2.ps, (ULONG)n, sp, pv);
        s1[0] = 0;
        for (int i = 0; i < n; i++) {
            char t[64];
            pv_desc(&pv[i], t, sizeof(t));
            if (strlen(s1) + strlen(t) + 2 < sizeof(s1)) { strcat(s1, t); strcat(s1, ";"); }
            if (SUCCEEDED(hr)) p_PropVariantClear(&pv[i]);
        }
        snprintf(v, vn, "read:%d,%lu:%08lX:%s", n, H(b & 0x7FFF), H(hr), s1);
    } else if (op == 21) {
        SW_PSPEC sp[2];
        int n = 1 + (int)(a % 2);
        for (int i = 0; i < n; i++) spec_make(&sp[i], (b >> (i * 5)) & 0x1F);
        hr = VCALL(C2.ps, PS_DeleteMultiple, PFN_PsDel)(C2.ps, (ULONG)n, sp);
        snprintf(v, vn, "delm:%d,%lu:%08lX", n, H(b & 0x3FF), H(hr));
    } else if (op == 22) {
        int k = (int)(c % 3);
        PROPID ids[2] = { kPropId[a % 8], kPropId[(a >> 3) % 8] };
        int n = 1 + (int)(b % 2);
        if (k == 0) {
            WCHAR *names[2] = { (WCHAR *)kPropName[(d) % 6], (WCHAR *)kPropName[(d >> 3) % 6] };
            hr = VCALL(C2.ps, PS_WritePropertyNames, PFN_PsWrNames)(C2.ps, (ULONG)n, ids, names);
            snprintf(s1, sizeof(s1), "wn%lu,%lu", H(d % 6), H((d >> 3) % 6));
        } else if (k == 1) {
            WCHAR *names[2] = { NULL, NULL };
            char t1[40], t2[40];
            hr = VCALL(C2.ps, PS_ReadPropertyNames, PFN_PsRdNames)(C2.ps, (ULONG)n, ids, names);
            w2a(names[0], 32, t1, sizeof(t1));
            w2a(names[1], 32, t2, sizeof(t2));
            snprintf(s1, sizeof(s1), "rn%s|%s,%d%d", t1, t2, names[0] != NULL, names[1] != NULL);
            for (int i = 0; i < 2; i++) if (names[i]) p_CoTaskMemFree(names[i]);
        } else {
            hr = VCALL(C2.ps, PS_DeletePropertyNames, PFN_PsDelNames)(C2.ps, (ULONG)n, ids);
            snprintf(s1, sizeof(s1), "dn");
        }
        snprintf(v, vn, "names:%d,%lX,%lX:%s:%08lX", n, H(ids[0]), H(ids[1]), s1, H(hr));
    } else if (op == 23) {
        void *e = NULL;
        uint32_t h = 2166136261u;
        int n = 0;
        hr = VCALL(C2.ps, PS_Enum, PFN_Out1)(C2.ps, &e);
        if (SUCCEEDED(hr) && e) {
            STATPROPSTG st;
            ULONG got = 0;
            while (n < 32 && VCALL(e, 3, PFN_EnumPs)(e, 1, &st, &got) == S_OK && got == 1) {
                char nm[40];
                w2a(st.lpwstrName, 32, nm, sizeof(nm));
                h = fnv_acc(h, nm, strlen(nm) + 1);
                h = fnv_acc(h, &st.propid, sizeof(PROPID));
                h = fnv_acc(h, &st.vt, sizeof(VARTYPE));
                if (st.lpwstrName) p_CoTaskMemFree(st.lpwstrName);
                n++;
            }
            com_rel(e);
        }
        snprintf(v, vn, "penum:%08lX:%d:%08X", H(hr), n, (unsigned)h);
    } else {
        int k = (int)(c % 4);
        STATPROPSETSTG st;
        memset(&st, 0, sizeof(st));
        if (k == 0) hr = VCALL(C2.ps, PS_Commit, PFN_Dw)(C2.ps, (a & 1) ? STGC_OVERWRITE : STGC_DEFAULT);
        else if (k == 1) hr = VCALL(C2.ps, PS_Revert, PFN_V0)(C2.ps);
        else if (k == 2) hr = VCALL(C2.ps, PS_SetClass, PFN_Guid)(C2.ps, &kClsVal);
        else hr = S_OK;
        h2 = VCALL(C2.ps, PS_Stat, PFN_PsStat)(C2.ps, &st);
        snprintf(s2, sizeof(s2), "%08X,%08X,%lX", (unsigned)afnv(&st.fmtid, sizeof(GUID)), (unsigned)afnv(&st.clsid, sizeof(GUID)),
                 H(st.grfFlags));
        snprintf(v, vn, "psmisc:%d:%08lX:%08lX:%s", k, H(hr), H(h2), s2);
    }
}

static void fuzz_com_stg(void)
{
    const uint64_t seed = 0x8902C0A157000002ULL;
    HMODULE mo = LoadLibraryA("ole32.dll"), ma = LoadLibraryA("oleaut32.dll");
    int ok;
    LOAD(mo, CreateILockBytesOnHGlobal); LOAD(mo, StgCreateDocfileOnILockBytes); LOAD(mo, StgOpenStorageOnILockBytes);
    LOAD(mo, StgIsStorageILockBytes); LOAD(mo, PropVariantClear); LOAD(mo, CoTaskMemFree); LOAD(mo, CoInitializeEx);
    LOAD(mo, CoUninitialize); LOAD(ma, SysAllocString); LOAD(ma, SysFreeString);
    ok = p_CreateILockBytesOnHGlobal && p_StgCreateDocfileOnILockBytes && p_StgOpenStorageOnILockBytes && p_StgIsStorageILockBytes &&
         p_PropVariantClear && p_CoTaskMemFree && p_CoInitializeEx && p_CoUninitialize && p_SysAllocString && p_SysFreeString;
    HRESULT hi = ok ? p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) : E_FAIL;
    memset(&C2, 0, sizeof(C2));
    run_domain("com_stg", seed, 25, ok, mo ? "noapi" : "nodll", stg_step);
    stg_release();
    com_clear(&C2.lb);
    if (SUCCEEDED(hi)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 3: xmllite writer/reader on HGLOBAL streams + MSXML 3.0 / 6.0 DOM editing (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IXmlReader = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID SW_IID_IXmlWriter = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID SW_CLSID_DOM30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const GUID SW_CLSID_DOM60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID SW_IID_DOMDoc = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID SW_IID_DOMDoc2 = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };

static HRESULT (WINAPI *p_CreateXmlReader)(const GUID *, void **, void *);
static HRESULT (WINAPI *p_CreateXmlWriter)(const GUID *, void **, void *);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
static HRESULT (WINAPI *p_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static UINT (WINAPI *p_SysStringLen)(BSTR);
static HRESULT (WINAPI *p_VariantClear)(VARIANT *);

typedef HRESULT (STDMETHODCALLTYPE *PFN_Unk)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_X0)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetProp)(void *, UINT, LONG_PTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RdNode)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RdStr)(void *, const WCHAR **, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RdUint)(void *, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W1)(void *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W2)(void *, const WCHAR *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W3)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W4)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WInt)(void *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WCh)(void *, WCHAR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WCh2)(void *, WCHAR, WCHAR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WChars)(void *, const WCHAR *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WRead)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WWrite)(void *, const void *, ULONG, ULONG *);

/* IXmlReader / IXmlWriter */
enum { XR_SetInput = 3, XR_GetProperty, XR_SetProperty, XR_Read, XR_GetNodeType, XR_MoveToFirstAttribute, XR_MoveToNextAttribute,
       XR_MoveToAttributeByName, XR_MoveToElement, XR_GetQualifiedName, XR_GetNamespaceUri, XR_GetLocalName, XR_GetPrefix, XR_GetValue,
       XR_ReadValueChunk, XR_GetBaseUri, XR_IsDefault, XR_IsEmptyElement, XR_GetLineNumber, XR_GetLinePosition, XR_GetAttributeCount,
       XR_GetDepth, XR_IsEOF };
enum { XW_SetOutput = 3, XW_GetProperty, XW_SetProperty, XW_WriteAttributes, XW_WriteAttributeString, XW_WriteCData, XW_WriteCharEntity,
       XW_WriteChars, XW_WriteComment, XW_WriteDocType, XW_WriteElementString, XW_WriteEndDocument, XW_WriteEndElement, XW_WriteEntityRef,
       XW_WriteFullEndElement, XW_WriteName, XW_WriteNmToken, XW_WriteNode, XW_WriteNodeShallow, XW_WriteProcessingInstruction,
       XW_WriteQualifiedName, XW_WriteRaw, XW_WriteRawChars, XW_WriteStartDocument, XW_WriteStartElement, XW_WriteString,
       XW_WriteSurrogateCharEntity, XW_WriteWhitespace, XW_Flush };

typedef HRESULT (STDMETHODCALLTYPE *PFN_GetB)(void *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PutB)(void *, BSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BOut)(void *, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BBOut)(void *, BSTR, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Out)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InOut)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InInOut)(void *, void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InsBefore)(void *, void *, VARIANT, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CrNode)(void *, VARIANT, BSTR, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LoadXML)(void *, BSTR, VARIANT_BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Long)(void *, LONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Item)(void *, LONG, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PutBool)(void *, VARIANT_BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetVar)(void *, VARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PutVar)(void *, VARIANT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetProperty)(void *, BSTR, VARIANT);

/* IXMLDOMNode (after the 7 IDispatch slots), IXMLDOMDocument, IXMLDOMDocument2, IXMLDOMNodeList, IXMLDOMParseError */
enum { DN_nodeName = 7, DN_get_nodeValue, DN_put_nodeValue, DN_nodeType, DN_parentNode, DN_childNodes, DN_firstChild, DN_lastChild,
       DN_previousSibling, DN_nextSibling, DN_attributes, DN_insertBefore, DN_replaceChild, DN_removeChild, DN_appendChild,
       DN_hasChildNodes, DN_ownerDocument, DN_cloneNode, DN_nodeTypeString, DN_get_text, DN_put_text, DN_specified, DN_definition,
       DN_get_nodeTypedValue, DN_put_nodeTypedValue, DN_get_dataType, DN_put_dataType, DN_xml, DN_transformNode, DN_selectNodes,
       DN_selectSingleNode, DN_parsed, DN_namespaceURI, DN_prefix, DN_baseName };
enum { DD_documentElement = 45, DD_createElement = 47, DD_createDocumentFragment, DD_createTextNode, DD_createComment,
       DD_createCDATASection, DD_createProcessingInstruction, DD_createAttribute, DD_createEntityReference, DD_getElementsByTagName,
       DD_createNode, DD_parseError = 60, DD_put_async = 63, DD_loadXML = 65, DD_put_preserveWhiteSpace = 72, DD2_setProperty = 80 };
enum { NL_item = 7, NL_length };
enum { PE_errorCode = 7, PE_line = 11, PE_linepos };

static const char *const kXml89[13] = {
    "<?xml version=\"1.0\"?><root a=\"1\" b='two'><child>text</child><child>more</child><empty/></root>",
    "<n:root xmlns:n=\"urn:sw89\" xmlns=\"urn:d\"><n:item n:attr=\"v\"/><plain>p</plain></n:root>",
    "<r><![CDATA[<raw> & ]]><!-- c --><?pi data?>tail</r>",
    "<r>&lt;&amp;&#65;&#x42;</r>",
    "<a><b></a>",
    "<a x=1/>",
    "<!DOCTYPE r [<!ENTITY e \"ent\">]><r>&e;</r>",
    "",
    "<r>  <s> </s>  </r>",
    "<a x=\"1\" x=\"2\"/>",
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- top --><doc/><?after x?>",
    "<p:a/>",
    "<root><x/></root><second/>",
};

static struct {
    void *w, *ws;    /* xmllite writer + its output stream */
    void *doc[2];    /* [0] MSXML 3.0, [1] MSXML 6.0 */
    void *node[4];
} X3;

static void *x_stream(const void *p, ULONG n)
{
    void *s = NULL;
    LARGE_INTEGER z;
    ULONG wr = 0;
    if (FAILED(p_CreateStreamOnHGlobal(NULL, TRUE, &s)) || !s) return NULL;
    z.QuadPart = 0;
    if (n) VCALL(s, 4, PFN_WWrite)(s, p, n, &wr);
    VCALL(s, 5, PFN_WSeek)(s, z, STREAM_SEEK_SET, NULL);
    return s;
}

/* Reads a document token by token: one letter per node type plus a hash of names/values. */
static void x_read(void *stm, int dtd, int frag, char *o, size_t on)
{
    static const char kTy[18] = { '?', 'E', 'A', 'T', 'C', '?', '?', 'P', 'c', '?', 'D', '?', '?', 'W', '?', '/', '?', 'X' };
    void *r = NULL;
    char seq[44];
    UINT n = 0, line = 0, pos = 0;
    int type = 0;
    uint32_t h = 2166136261u;
    HRESULT hr = p_CreateXmlReader(&SW_IID_IXmlReader, &r, NULL);
    if (FAILED(hr) || !r) { snprintf(o, on, "cr%08lX", H(hr)); return; }
    HRESULT hp = VCALL(r, XR_SetProperty, PFN_SetProp)(r, 4 /* DtdProcessing */, dtd);
    if (frag) VCALL(r, XR_SetProperty, PFN_SetProp)(r, 1 /* ConformanceLevel */, 1 /* Fragment */);
    hr = VCALL(r, XR_SetInput, PFN_Unk)(r, stm);
    while (SUCCEEDED(hr) && n < 200 && (hr = VCALL(r, XR_Read, PFN_RdNode)(r, &type)) == S_OK) {
        const WCHAR *s = NULL;
        UINT len = 0, ac = 0;
        if (n < sizeof(seq) - 1) seq[n] = (type >= 0 && type < 18) ? kTy[type] : '#';
        n++;
        if (VCALL(r, XR_GetQualifiedName, PFN_RdStr)(r, &s, &len) == S_OK && s) h = fnv_acc(h, s, len * sizeof(WCHAR));
        if (VCALL(r, XR_GetNamespaceUri, PFN_RdStr)(r, &s, &len) == S_OK && s) h = fnv_acc(h, s, len * sizeof(WCHAR));
        if (VCALL(r, XR_GetValue, PFN_RdStr)(r, &s, &len) == S_OK && s) h = fnv_acc(h, s, len * sizeof(WCHAR));
        if (type == 1 && VCALL(r, XR_GetAttributeCount, PFN_RdUint)(r, &ac) == S_OK) h = fnv_acc(h, &ac, sizeof(ac));
    }
    seq[n < sizeof(seq) - 1 ? n : sizeof(seq) - 1] = 0;
    VCALL(r, XR_GetLineNumber, PFN_RdUint)(r, &line);
    VCALL(r, XR_GetLinePosition, PFN_RdUint)(r, &pos);
    snprintf(o, on, "%08lX:%08lX:%u:%s:%08X:%u,%u", H(hp), H(hr), n, seq, (unsigned)h, line, pos);
    com_rel(r);
}

static HRESULT xw_new(uint32_t props)
{
    com_clear(&X3.w);
    com_clear(&X3.ws);
    HRESULT hr = p_CreateXmlWriter(&SW_IID_IXmlWriter, &X3.w, NULL);
    if (FAILED(hr) || !X3.w) { X3.w = NULL; return hr; }
    X3.ws = x_stream(NULL, 0);
    VCALL(X3.w, XW_SetProperty, PFN_SetProp)(X3.w, 2 /* ByteOrderMark */, FALSE);
    VCALL(X3.w, XW_SetProperty, PFN_SetProp)(X3.w, 1 /* Indent */, (LONG_PTR)(props & 1));
    VCALL(X3.w, XW_SetProperty, PFN_SetProp)(X3.w, 3 /* OmitXmlDeclaration */, (LONG_PTR)((props >> 1) & 1));
    VCALL(X3.w, XW_SetProperty, PFN_SetProp)(X3.w, 4 /* ConformanceLevel */, (LONG_PTR)((props >> 2) % 3));
    VCALL(X3.w, XW_SetProperty, PFN_SetProp)(X3.w, 5 /* CompactEmptyElement */, (LONG_PTR)((props >> 4) & 1));
    return VCALL(X3.w, XW_SetOutput, PFN_Unk)(X3.w, X3.ws);
}

static BSTR x_bstr(const char *s)
{
    WCHAR w[512];
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, w, 512);
    if (n <= 0) w[0] = 0;
    return p_SysAllocString(w);
}

static void x_bdesc(BSTR b, char *o, size_t on)
{
    UINT n = b ? p_SysStringLen(b) : 0;
    char t[64];
    w2a(b, 48, t, sizeof(t));
    snprintf(o, on, "%u#%08X:%s", n, (unsigned)afnv(b, n * sizeof(WCHAR)), b ? t : "(null)");
}

static void node_xml(void *n, char *o, size_t on)
{
    BSTR x = NULL;
    HRESULT hr = n ? VCALL(n, DN_xml, PFN_GetB)(n, &x) : E_POINTER;
    char t[96];
    x_bdesc(x, t, sizeof(t));
    snprintf(o, on, "%08lX:%s", H(hr), t);
    if (x) p_SysFreeString(x);
}

static void *dom_target(uint32_t s, int *tag)
{
    void *d = X3.doc[s & 1];
    *tag = (int)(s % 6);
    if (*tag < 2) return d;
    if (*tag == 2 && d) {
        void *root = NULL;
        if (SUCCEEDED(VCALL(d, DD_documentElement, PFN_Out)(d, &root)) && root) return root; /* caller releases */
        *tag = 9;
        return NULL;
    }
    return X3.node[*tag - 3];
}

static void dom_target_done(int tag, void *p) { if (tag == 2) com_rel(p); }

static HRESULT dom_create(int k, int keepws)
{
    com_clear(&X3.doc[k]);
    for (int i = 0; i < 4; i++) com_clear(&X3.node[i]);
    HRESULT hr = p_CoCreateInstance(k ? &SW_CLSID_DOM60 : &SW_CLSID_DOM30, NULL, CLSCTX_INPROC_SERVER, &SW_IID_DOMDoc, &X3.doc[k]);
    if (FAILED(hr)) X3.doc[k] = NULL;
    if (X3.doc[k]) {
        VCALL(X3.doc[k], DD_put_async, PFN_PutBool)(X3.doc[k], VARIANT_FALSE);
        hr = VCALL(X3.doc[k], DD_put_preserveWhiteSpace, PFN_PutBool)(X3.doc[k], keepws ? VARIANT_TRUE : VARIANT_FALSE);
    }
    return hr;
}

static void xml_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const WCHAR *const kEl[6] = { L"root", L"item", L"x", L"bad name", L"", L"n:q" };
    static const WCHAR *const kTxt[5] = { L"hello", L"a<b&c>", L"]]>", L"\x00e9\x4e2d", L"--" };
    HRESULT hr = E_UNEXPECTED, h2 = E_UNEXPECTED;
    char s1[200], s2[120];
    void *w = X3.w;
    if (op >= 1 && op <= 8 && !w) op = 0;
    if (op == 0) {
        hr = xw_new(a);
        snprintf(v, vn, "xwnew:%lX:%08lX:%d", H(a & 0x1F), H(hr), X3.w != NULL);
    } else if (op == 1) {
        hr = VCALL(w, XW_WriteStartDocument, PFN_WInt)(w, (int)(a % 4));
        snprintf(v, vn, "xw.startdoc:%lu:%08lX", H(a % 4), H(hr));
    } else if (op == 2) {
        const WCHAR *pre = (b & 1) ? L"p" : (b & 2) ? L"" : NULL, *ns = (b & 4) ? L"urn:sw89" : (b & 8) ? L"" : NULL;
        hr = VCALL(w, XW_WriteStartElement, PFN_W3)(w, pre, kEl[a % 6], ns);
        snprintf(v, vn, "xw.start:%lu,%lX:%08lX", H(a % 6), H(b & 15), H(hr));
    } else if (op == 3) {
        static const WCHAR *const kAt[5][4] = { { NULL, L"id", NULL, L"1" }, { L"xmlns", L"p", NULL, L"urn:x" },
                                                { NULL, L"xmlns", NULL, L"urn:d" }, { L"q", L"k", L"urn:q", L"v&<\"" },
                                                { NULL, L"1bad", NULL, L"" } };
        const WCHAR *const *at = kAt[a % 5];
        hr = VCALL(w, XW_WriteAttributeString, PFN_W4)(w, at[0], at[1], at[2], at[3]);
        snprintf(v, vn, "xw.attr:%lu:%08lX", H(a % 5), H(hr));
    } else if (op == 4) {
        int k = (int)(b % 4);
        if (k == 0) hr = VCALL(w, XW_WriteString, PFN_W1)(w, kTxt[a % 5]);
        else if (k == 1) hr = VCALL(w, XW_WriteChars, PFN_WChars)(w, kTxt[a % 5], (UINT)(c % 4));
        else if (k == 2) { static const WCHAR kCe[4] = { 0x41, 0xE9, 0xFFFF, 0 }; hr = VCALL(w, XW_WriteCharEntity, PFN_WCh)(w, kCe[a % 4]); }
        else hr = VCALL(w, XW_WriteSurrogateCharEntity, PFN_WCh2)(w, (a & 1) ? 0xDC00 : 0xDE00, (a & 2) ? 0xD83D : 0x0041);
        snprintf(v, vn, "xw.text:%d,%lu,%lu:%08lX", k, H(a % 5), H(c % 4), H(hr));
    } else if (op == 5) {
        int k = (int)(b % 4);
        if (k == 0) hr = VCALL(w, XW_WriteCData, PFN_W1)(w, (a & 1) ? L"x]]>y" : L"raw<data>");
        else if (k == 1) hr = VCALL(w, XW_WriteComment, PFN_W1)(w, (a & 1) ? L"bad--comment-" : L" c ");
        else if (k == 2) hr = VCALL(w, XW_WriteProcessingInstruction, PFN_W2)(w, (a & 1) ? L"xml" : (a & 2) ? L"pi" : L"XmL", L"d?>");
        else hr = VCALL(w, XW_WriteWhitespace, PFN_W1)(w, (a & 1) ? L" \t\r\n" : L" x ");
        snprintf(v, vn, "xw.misc:%d,%lu:%08lX", k, H(a & 3), H(hr));
    } else if (op == 6) {
        int k = (int)(b % 3);
        if (k == 0) hr = VCALL(w, XW_WriteEndElement, PFN_X0)(w);
        else if (k == 1) hr = VCALL(w, XW_WriteFullEndElement, PFN_X0)(w);
        else hr = VCALL(w, XW_WriteEndDocument, PFN_X0)(w);
        snprintf(v, vn, "xw.end:%d:%08lX", k, H(hr));
    } else if (op == 7) {
        int k = (int)(b % 7);
        if (k == 0) hr = VCALL(w, XW_WriteElementString, PFN_W4)(w, NULL, kEl[a % 6], (c & 1) ? L"urn:e" : NULL, (c & 2) ? NULL : kTxt[a % 5]);
        else if (k == 1) hr = VCALL(w, XW_WriteName, PFN_W1)(w, kEl[a % 6]);
        else if (k == 2) hr = VCALL(w, XW_WriteNmToken, PFN_W1)(w, (a & 1) ? L"1abc" : L"a b");
        else if (k == 3) hr = VCALL(w, XW_WriteQualifiedName, PFN_W2)(w, L"local", (a & 1) ? L"urn:sw89" : L"urn:none");
        else if (k == 4) hr = VCALL(w, XW_WriteRaw, PFN_W1)(w, (a & 1) ? L"<raw/>" : L"&bad");
        else if (k == 5) hr = VCALL(w, XW_WriteDocType, PFN_W4)(w, L"r", (a & 1) ? L"-//X//Y" : NULL, (a & 2) ? L"r.dtd" : NULL, NULL);
        else hr = VCALL(w, XW_WriteEntityRef, PFN_W1)(w, (a & 1) ? L"amp" : L"1x");
        snprintf(v, vn, "xw.node:%d,%lu,%lu:%08lX", k, H(a % 6), H(c & 3), H(hr));
    } else if (op == 8 && !X3.ws) {
        snprintf(v, vn, "xw.flush:nostream");
    } else if (op == 8) {
        LARGE_INTEGER z;
        ULARGE_INTEGER end;
        BYTE buf[2048];
        ULONG got = 0;
        char t[100];
        z.QuadPart = 0;
        end.QuadPart = 0;
        h2 = VCALL(w, XW_Flush, PFN_X0)(w);
        VCALL(X3.ws, 5, PFN_WSeek)(X3.ws, z, STREAM_SEEK_END, &end);
        VCALL(X3.ws, 5, PFN_WSeek)(X3.ws, z, STREAM_SEEK_SET, NULL);
        VCALL(X3.ws, 3, PFN_WRead)(X3.ws, buf, sizeof(buf), &got);
        VCALL(X3.ws, 5, PFN_WSeek)(X3.ws, z, STREAM_SEEK_SET, NULL);
        size_t i = 0;
        for (; i < got && i < 72; i++) t[i] = (buf[i] >= 0x20 && buf[i] < 0x7F) ? (char)buf[i] : '?';
        t[i] = 0;
        x_read(X3.ws, 1, (int)(b & 1), s1, sizeof(s1));
        VCALL(X3.ws, 5, PFN_WSeek)(X3.ws, z, STREAM_SEEK_END, NULL); /* keep appending after the read-back */
        snprintf(v, vn, "xw.flush:%08lX:%lu#%08X:%s:%s", H(h2), H(end.LowPart), (unsigned)afnv(buf, got), t, s1);
    } else if (op == 9 || op == 10) {
        uint32_t si = a % 13;
        void *s = x_stream(kXml89[si], (ULONG)strlen(kXml89[si]));
        if (!s) { snprintf(v, vn, "xr:nostream"); return; }
        x_read(s, op == 10 ? (int)(b % 3) : 0, op == 10 ? (int)((b >> 2) & 1) : 0, s1, sizeof(s1));
        com_rel(s);
        snprintf(v, vn, "xr%d:%lu,%lu:%s", (int)op - 9, H(si), H(op == 10 ? b % 8 : 0), s1);
    } else if (op == 11) {
        int k = (int)(b & 1);
        hr = dom_create(k, (int)(a & 1));
        if (X3.doc[k]) h2 = S_OK;
        snprintf(v, vn, "domnew:%d,ws%lu:%08lX:%d:%08lX", k ? 6 : 3, H(a & 1), H(hr), X3.doc[k] != NULL, H(h2));
    } else if (!X3.doc[b & 1] && (dom_create((int)(b & 1), 0), !X3.doc[b & 1])) {
        snprintf(v, vn, "dom:%lu,%d:nodoc", H(op), (int)(b & 1));
    } else if (op == 12) {
        void *doc = X3.doc[b & 1], *pe = NULL;
        uint32_t si = a % 13;
        BSTR s = x_bstr(kXml89[si]);
        VARIANT_BOOL okb = 7;
        LONG code = 0, line = 0, pos = 0;
        hr = VCALL(doc, DD_loadXML, PFN_LoadXML)(doc, s, &okb);
        p_SysFreeString(s);
        if (SUCCEEDED(VCALL(doc, DD_parseError, PFN_Out)(doc, &pe)) && pe) {
            VCALL(pe, PE_errorCode, PFN_Long)(pe, &code);
            VCALL(pe, PE_line, PFN_Long)(pe, &line);
            VCALL(pe, PE_linepos, PFN_Long)(pe, &pos);
            com_rel(pe);
        }
        for (int i = 0; i < 4; i++) com_clear(&X3.node[i]); /* nodes of the old tree stay valid, but start fresh */
        snprintf(v, vn, "load:%d,%lu:%08lX:%d:%08lX:%ld,%ld", (b & 1) ? 6 : 3, H(si), H(hr), okb, H(code), (long)line, (long)pos);
    } else if (op == 13) {
        int tag;
        void *n = dom_target(b, &tag);
        node_xml(n, s1, sizeof(s1));
        dom_target_done(tag, n);
        snprintf(v, vn, "xml:%d,t%d:%s", (b & 1) ? 6 : 3, tag, s1);
    } else if (op == 14 || op == 15) {
        void *doc = X3.doc[b & 1], *out = NULL;
        int slot = (int)(d % 4);
        int k = (int)(a % 9);
        if (op == 14) {
            static const LONG kType[9] = { 1, 2, 3, 4, 5, 7, 8, 11, 99 };
            static const WCHAR *const kNs[3] = { NULL, L"urn:sw89", L"" };
            VARIANT ty;
            memset(&ty, 0, sizeof(ty));
            V_VT(&ty) = VT_I4;
            V_I4(&ty) = kType[k];
            BSTR nm = p_SysAllocString((c & 3) == 3 ? L"n:qual" : kEl[c % 6]);
            BSTR ns = kNs[(c >> 3) % 3] ? p_SysAllocString(kNs[(c >> 3) % 3]) : NULL;
            hr = VCALL(doc, DD_createNode, PFN_CrNode)(doc, ty, nm, ns, &out);
            p_SysFreeString(nm);
            if (ns) p_SysFreeString(ns);
            snprintf(s2, sizeof(s2), "crnode:%ld,%lu,%lu", (long)kType[k], H((c & 3) == 3 ? 9 : c % 6), H((c >> 3) % 3));
        } else {
            BSTR x1 = p_SysAllocString(kEl[c % 6]), x2 = p_SysAllocString(kTxt[c % 5]), x3 = p_SysAllocString(L"");
            switch (k) {
            case 0: hr = VCALL(doc, DD_createElement, PFN_BOut)(doc, x1, &out); break;
            case 1: hr = VCALL(doc, DD_createAttribute, PFN_BOut)(doc, x1, &out); break;
            case 2: hr = VCALL(doc, DD_createEntityReference, PFN_BOut)(doc, (c & 8) ? x1 : x2, &out); break;
            case 3: hr = VCALL(doc, DD_createProcessingInstruction, PFN_BBOut)(doc, (c & 8) ? x1 : x3, x2, &out); break;
            case 4: hr = VCALL(doc, DD_createComment, PFN_BOut)(doc, x2, &out); break;
            case 5: hr = VCALL(doc, DD_createCDATASection, PFN_BOut)(doc, x2, &out); break;
            case 6: hr = VCALL(doc, DD_createTextNode, PFN_BOut)(doc, x2, &out); break;
            case 7: hr = VCALL(doc, DD_createDocumentFragment, PFN_Out)(doc, &out); break;
            default: {
                BSTR xml = p_SysAllocString(L"xml"), dv = p_SysAllocString(L"version=\"1.0\"");
                hr = VCALL(doc, DD_createProcessingInstruction, PFN_BBOut)(doc, xml, dv, &out);
                p_SysFreeString(xml);
                p_SysFreeString(dv);
            }
            }
            p_SysFreeString(x1);
            p_SysFreeString(x2);
            p_SysFreeString(x3);
            snprintf(s2, sizeof(s2), "create:%d,%lu", k, H(c % 6));
        }
        if (FAILED(hr)) out = NULL;
        if (out) { com_rel(X3.node[slot]); X3.node[slot] = out; }
        node_xml(out, s1, sizeof(s1));
        snprintf(v, vn, "%s,%d>n%d:%08lX:%s", s2, (b & 1) ? 6 : 3, slot, H(hr), s1);
    } else if (op == 16 || op == 17) {
        int tag;
        void *parent = dom_target(c, &tag), *child = X3.node[d % 4], *out = NULL;
        if (!parent) { snprintf(v, vn, "append:t%d:noparent", tag); return; }
        if (op == 16) {
            hr = VCALL(parent, DN_appendChild, PFN_InOut)(parent, (a & 15) == 0 ? NULL : child, &out);
            snprintf(s2, sizeof(s2), "append:t%d,n%lu,%d", tag, H(d % 4), (a & 15) == 0);
        } else {
            VARIANT ref;
            void *first = NULL;
            int rk = (int)(a % 3);
            memset(&ref, 0, sizeof(ref));
            if (rk == 1 && SUCCEEDED(VCALL(parent, DN_firstChild, PFN_Out)(parent, &first)) && first) {
                V_VT(&ref) = VT_UNKNOWN;
                V_UNKNOWN(&ref) = (IUnknown *)first;
            } else if (rk == 2) {
                V_VT(&ref) = VT_UNKNOWN;
                V_UNKNOWN(&ref) = (IUnknown *)X3.node[(d + 1) % 4];
                if (!X3.node[(d + 1) % 4]) V_VT(&ref) = VT_NULL;
            }
            hr = VCALL(parent, DN_insertBefore, PFN_InsBefore)(parent, child, ref, &out);
            com_rel(first);
            snprintf(s2, sizeof(s2), "insbefore:t%d,n%lu,r%d,%d", tag, H(d % 4), rk, V_VT(&ref));
        }
        com_rel(out);
        node_xml(parent, s1, sizeof(s1));
        dom_target_done(tag, parent);
        snprintf(v, vn, "%s,%d,%d:%08lX:%s", s2, (b & 1) ? 6 : 3, child != NULL, H(hr), s1);
    } else if (op == 18) {
        int tag;
        void *parent = dom_target(c, &tag), *out = NULL, *kid = NULL;
        int k = (int)(a % 3);
        if (!parent) { snprintf(v, vn, "remove:t%d:noparent", tag); return; }
        if (k == 0) {
            if (SUCCEEDED(VCALL(parent, DN_lastChild, PFN_Out)(parent, &kid)) && kid) hr = VCALL(parent, DN_removeChild, PFN_InOut)(parent, kid, &out);
            else hr = S_FALSE;
        } else if (k == 1) {
            hr = VCALL(parent, DN_removeChild, PFN_InOut)(parent, X3.node[d % 4], &out);
        } else {
            if (SUCCEEDED(VCALL(parent, DN_firstChild, PFN_Out)(parent, &kid)) && kid)
                hr = VCALL(parent, DN_replaceChild, PFN_InInOut)(parent, X3.node[d % 4], kid, &out);
            else hr = S_FALSE;
        }
        com_rel(kid);
        com_rel(out);
        node_xml(parent, s1, sizeof(s1));
        dom_target_done(tag, parent);
        snprintf(v, vn, "remove:%d,t%d,n%lu,%d:%08lX:%s", k, tag, H(d % 4), (b & 1) ? 6 : 3, H(hr), s1);
    } else if (op == 19) {
        int tag;
        void *n = dom_target(c, &tag);
        BSTR nm = NULL, bn = NULL, tx = NULL, pf = NULL, ns = NULL;
        LONG ty = -1;
        char t1[40], t2[40], t3[64], t4[24], t5[40];
        if (!n) { snprintf(v, vn, "info:t%d:none", tag); return; }
        hr = VCALL(n, DN_nodeName, PFN_GetB)(n, &nm);
        h2 = VCALL(n, DN_baseName, PFN_GetB)(n, &bn);
        HRESULT h3 = VCALL(n, DN_get_text, PFN_GetB)(n, &tx);
        HRESULT h4 = VCALL(n, DN_prefix, PFN_GetB)(n, &pf);
        HRESULT h5 = VCALL(n, DN_namespaceURI, PFN_GetB)(n, &ns);
        HRESULT h6 = VCALL(n, DN_nodeType, PFN_Long)(n, &ty);
        w2a(nm, 32, t1, sizeof(t1)); w2a(bn, 32, t2, sizeof(t2)); w2a(tx, 48, t3, sizeof(t3)); w2a(pf, 16, t4, sizeof(t4));
        w2a(ns, 32, t5, sizeof(t5));
        snprintf(v, vn, "info:t%d,%d:%lX,%s:%lX,%s:%lX,%s:%lX,%s:%lX,%s:%lX,%ld", tag, (c & 1) ? 6 : 3, H(hr), t1, H(h2), t2, H(h3), t3,
                 H(h4), t4, H(h5), t5, H(h6), (long)ty);
        p_SysFreeString(nm); p_SysFreeString(bn); p_SysFreeString(tx); p_SysFreeString(pf); p_SysFreeString(ns);
        dom_target_done(tag, n);
    } else if (op == 20) {
        int tag;
        void *n = dom_target(c, &tag);
        if (!n) { snprintf(v, vn, "puttext:t%d:none", tag); return; }
        if (a & 1) {
            BSTR t = p_SysAllocString(kTxt[a % 5]);
            hr = VCALL(n, DN_put_text, PFN_PutB)(n, t);
            p_SysFreeString(t);
        } else {
            VARIANT val;
            memset(&val, 0, sizeof(val));
            V_VT(&val) = (a & 2) ? VT_BSTR : VT_I4;
            if (a & 2) V_BSTR(&val) = p_SysAllocString(kTxt[(a >> 2) % 5]);
            else V_I4(&val) = 42;
            hr = VCALL(n, DN_put_nodeValue, PFN_PutVar)(n, val);
            p_VariantClear(&val);
        }
        node_xml(n, s1, sizeof(s1));
        dom_target_done(tag, n);
        snprintf(v, vn, "puttext:t%d,%d,%lu:%08lX:%s", tag, (c & 1) ? 6 : 3, H(a & 3), H(hr), s1);
    } else if (op == 21) {
        static const WCHAR *const kXp[10] = { L"/root/child", L"//*", L"//@*", L"/r/text()", L"//n:item", L"count(//*)", L"//[",
                                              L"child[2]", L"//child[last()]", L"/*/node()" };
        void *doc = X3.doc[b & 1], *d2 = NULL, *list = NULL, *one = NULL;
        uint32_t xi = a % 10;
        int setlang = (int)(c % 3);
        static const int kSelDoc[4] = { 0, 1, 2, 10 };
        if (d & 3) { /* usually select over a freshly loaded document */
            BSTR s = x_bstr(kXml89[kSelDoc[(d >> 2) % 4]]);
            VARIANT_BOOL okb = 0;
            VCALL(doc, DD_loadXML, PFN_LoadXML)(doc, s, &okb);
            p_SysFreeString(s);
            for (int i = 0; i < 4; i++) com_clear(&X3.node[i]);
        }
        h2 = S_FALSE;
        if (setlang && SUCCEEDED(VCALL(doc, 0, PFN_QI)(doc, &SW_IID_DOMDoc2, &d2)) && d2) {
            VARIANT pv;
            BSTR pn = p_SysAllocString(setlang == 1 ? L"SelectionLanguage" : L"SelectionNamespaces");
            memset(&pv, 0, sizeof(pv));
            V_VT(&pv) = VT_BSTR;
            V_BSTR(&pv) = p_SysAllocString(setlang == 1 ? L"XPath" : L"xmlns:n='urn:sw89'");
            h2 = VCALL(d2, DD2_setProperty, PFN_SetProperty)(d2, pn, pv);
            p_VariantClear(&pv);
            p_SysFreeString(pn);
            com_rel(d2);
        }
        BSTR q = p_SysAllocString(kXp[xi]);
        LONG n = -1;
        uint32_t h = 2166136261u;
        hr = VCALL(doc, DN_selectNodes, PFN_BOut)(doc, q, &list);
        if (SUCCEEDED(hr) && list) {
            VCALL(list, NL_length, PFN_Long)(list, &n);
            for (LONG i = 0; i < n && i < 32; i++) {
                void *it = NULL;
                BSTR x = NULL;
                if (SUCCEEDED(VCALL(list, NL_item, PFN_Item)(list, i, &it)) && it) {
                    if (SUCCEEDED(VCALL(it, DN_xml, PFN_GetB)(it, &x)) && x) { h = fnv_acc(h, x, p_SysStringLen(x) * sizeof(WCHAR)); p_SysFreeString(x); }
                    com_rel(it);
                }
            }
            com_rel(list);
        }
        HRESULT h3 = VCALL(doc, DN_selectSingleNode, PFN_BOut)(doc, q, &one);
        node_xml(one, s1, 80);
        com_rel(one);
        p_SysFreeString(q);
        snprintf(v, vn, "select:%d,%lu,l%d,d%lu:%08lX:%08lX:%ld#%08X:%08lX:%s", (b & 1) ? 6 : 3, H(xi), setlang, H((d & 3) ? (uint32_t)kSelDoc[(d >> 2) % 4] : 99u), H(h2), H(hr), (long)n,
                 (unsigned)h, H(h3), s1);
    } else if (op == 22) {
        void *doc = X3.doc[b & 1], *pi = NULL, *out = NULL;
        BSTR s = x_bstr(kXml89[(a & 1) ? 10 : 0]);
        VARIANT_BOOL okb = 0;
        int k = (int)(c % 4);
        hr = VCALL(doc, DD_loadXML, PFN_LoadXML)(doc, s, &okb);
        p_SysFreeString(s);
        for (int i = 0; i < 4; i++) com_clear(&X3.node[i]);
        h2 = VCALL(doc, DN_firstChild, PFN_Out)(doc, &pi);
        HRESULT h3 = E_UNEXPECTED;
        if (pi) {
            if (k == 0) { BSTR t = p_SysAllocString(L"version=\"2.0\""); h3 = VCALL(pi, DN_put_text, PFN_PutB)(pi, t); p_SysFreeString(t); }
            else if (k == 1) {
                VARIANT val;
                memset(&val, 0, sizeof(val));
                V_VT(&val) = VT_BSTR;
                V_BSTR(&val) = p_SysAllocString(L"version=\"1.0\" standalone=\"yes\"");
                h3 = VCALL(pi, DN_put_nodeValue, PFN_PutVar)(pi, val);
                p_VariantClear(&val);
            } else if (k == 2) h3 = VCALL(doc, DN_removeChild, PFN_InOut)(doc, pi, &out);
            else {
                BSTR xml = p_SysAllocString(L"xml"), dv = p_SysAllocString(L"version=\"1.0\"");
                void *pi2 = NULL;
                h3 = VCALL(doc, DD_createProcessingInstruction, PFN_BBOut)(doc, xml, dv, &pi2);
                if (pi2) { h3 = VCALL(doc, DN_appendChild, PFN_InOut)(doc, pi2, &out); com_rel(pi2); }
                p_SysFreeString(xml);
                p_SysFreeString(dv);
            }
        }
        com_rel(out);
        com_rel(pi);
        node_xml(doc, s1, sizeof(s1));
        snprintf(v, vn, "xmlpi:%d,%lu,%d:%08lX,%d:%08lX:%08lX:%s", (b & 1) ? 6 : 3, H(a & 1), k, H(hr), okb, H(h2), H(h3), s1);
    } else {
        void *doc = X3.doc[b & 1];
        int k = (int)(a % 8);
        VARIANT_BOOL okb = 7;
        switch (k) {
        case 0: hr = VCALL(doc, DD_loadXML, PFN_LoadXML)(doc, NULL, &okb); break;
        case 1: hr = VCALL(doc, DD_createElement, PFN_BOut)(doc, NULL, NULL); break;
        case 2: hr = VCALL(doc, DN_appendChild, PFN_InOut)(doc, NULL, NULL); break;
        case 3: hr = VCALL(doc, DN_selectNodes, PFN_BOut)(doc, NULL, NULL); break;
        case 4: hr = VCALL(doc, DN_xml, PFN_GetB)(doc, NULL); break;
        case 5: hr = VCALL(doc, DN_removeChild, PFN_InOut)(doc, NULL, NULL); break;
        case 6: hr = VCALL(doc, DN_get_text, PFN_GetB)(doc, NULL); break;
        default: {
            VARIANT z;
            void *o = NULL;
            memset(&z, 0, sizeof(z));
            hr = VCALL(doc, DD_createNode, PFN_CrNode)(doc, z, NULL, NULL, &o);
            com_rel(o);
        }
        }
        snprintf(v, vn, "dombad:%d,%d:%08lX:%d", (b & 1) ? 6 : 3, k, H(hr), okb);
    }
}

static void fuzz_xml_ms(void)
{
    const uint64_t seed = 0x8903A4D1C0FFEE03ULL;
    HMODULE mx = LoadLibraryA("xmllite.dll"), mo = LoadLibraryA("ole32.dll"), ma = LoadLibraryA("oleaut32.dll");
    int ok;
    LOAD(mx, CreateXmlReader); LOAD(mx, CreateXmlWriter); LOAD(mo, CreateStreamOnHGlobal); LOAD(mo, CoCreateInstance);
    LOAD(mo, CoInitializeEx); LOAD(mo, CoUninitialize); LOAD(ma, SysAllocString); LOAD(ma, SysFreeString); LOAD(ma, SysStringLen);
    LOAD(ma, VariantClear);
    ok = p_CreateXmlReader && p_CreateXmlWriter && p_CreateStreamOnHGlobal && p_CoCreateInstance && p_CoInitializeEx && p_CoUninitialize &&
         p_SysAllocString && p_SysFreeString && p_SysStringLen && p_VariantClear;
    HRESULT hi = ok ? p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) : E_FAIL;
    memset(&X3, 0, sizeof(X3));
    run_domain("xml_ms", seed, 24, ok, mx ? "noapi" : "nodll", xml_step);
    com_clear(&X3.w);
    com_clear(&X3.ws);
    for (int i = 0; i < 4; i++) com_clear(&X3.node[i]);
    com_clear(&X3.doc[0]);
    com_clear(&X3.doc[1]);
    if (SUCCEEDED(hi)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 4: shell32 ID lists, shell items and known folders (200 steps)
 * ========================================================================= */
/* Read-only: only existing system folders/files and one missing path are parsed; nothing is created. Paths and
 * display names go through norm_w (Windows directory, profile, user and computer names replaced, lowered). ID lists
 * are logged by item count and size, never by content (filesystem items embed file times). */
static const GUID SW_IID_IShellItem = { 0x43826D1E, 0xE718, 0x42EE, { 0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE } };
static const GUID kKf[8] = {
    { 0xF38BF404, 0x1D43, 0x42F2, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } }, /* Windows */
    { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } }, /* System */
    { 0xD65231B0, 0xB2F1, 0x4857, { 0xA4, 0xCE, 0xA8, 0xE7, 0xC6, 0xEA, 0x7D, 0x27 } }, /* SystemX86 */
    { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } }, /* Fonts */
    { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } }, /* ProgramFiles */
    { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } }, /* Profile */
    { 0x0AC0837C, 0xBBF8, 0x452A, { 0x85, 0x0D, 0x79, 0xD0, 0x8E, 0x66, 0x7C, 0xA7 } }, /* ComputerFolder (virtual) */
    { 0xDEADBEEF, 0x0089, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 0x89 } },                   /* not a known folder */
};

#define SW_SFGAO_LINK 0x00010000u
#define SW_SFGAO_STREAM 0x00400000u
#define SW_SFGAO_BROWSABLE 0x08000000u
#define SW_SFGAO_FILESYSANCESTOR 0x10000000u
#define SW_SFGAO_FOLDER 0x20000000u
#define SW_SFGAO_FILESYSTEM 0x40000000u
static HRESULT (WINAPI *p_SHParseDisplayName)(const WCHAR *, void *, void **, ULONG, ULONG *);
static BOOL (WINAPI *p_SHGetPathFromIDListEx)(const void *, WCHAR *, DWORD, int);
static void *(WINAPI *p_ILCombine)(const void *, const void *);
static void *(WINAPI *p_ILClone)(const void *);
static void *(WINAPI *p_ILCloneFirst)(const void *);
static void *(WINAPI *p_ILFindLastID)(const void *);
static BOOL (WINAPI *p_ILRemoveLastID)(void *);
static BOOL (WINAPI *p_ILIsEqual)(const void *, const void *);
static BOOL (WINAPI *p_ILIsParent)(const void *, const void *, BOOL);
static void *(WINAPI *p_ILFindChild)(const void *, const void *);
static UINT (WINAPI *p_ILGetSize)(const void *);
static void (WINAPI *p_ILFree)(void *);
static void *(WINAPI *p_ILCreateFromPathW)(const WCHAR *);
static HRESULT (WINAPI *p_SHCreateItemFromParsingName)(const WCHAR *, void *, const GUID *, void **);
static HRESULT (WINAPI *p_SHCreateItemFromIDList)(const void *, const GUID *, void **);
static HRESULT (WINAPI *p_SHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, WCHAR **);
static HRESULT (WINAPI *p_SHGetKnownFolderIDList)(const GUID *, DWORD, HANDLE, void **);
static HRESULT (WINAPI *p_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, WCHAR *);

typedef HRESULT (STDMETHODCALLTYPE *PFN_SiParent)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SiName)(void *, int, WCHAR **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SiAttr)(void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SiCmp)(void *, void *, DWORD, int *);
enum { SI_BindToHandler = 3, SI_GetParent, SI_GetDisplayName, SI_GetAttributes, SI_Compare };

static struct {
    WCHAR path[12][MAX_PATH + 16];
    void *pidl[4];
    void *item[3];
} S4;

static void sh_paths(void)
{
    static const WCHAR *const kSuffix[12] = { L"", L"\\System32", L"\\System32\\kernel32.dll", NULL, L"\\TitaniaNoSuchDir\\x.txt",
                                              NULL, NULL, NULL, L"\\System32\\", L"\\SYSTEM32\\KERNEL32.DLL", L"\\System32\\ntdll.dll", NULL };
    for (int i = 0; i < 12; i++) {
        if (kSuffix[i]) { wcscpy(S4.path[i], g_win); wcscat(S4.path[i], kSuffix[i]); }
    }
    wcsncpy(S4.path[3], g_win, 3); /* drive root, e.g. C:\ */
    S4.path[3][3] = 0;
    wcscpy(S4.path[5], L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}");
    S4.path[6][0] = 0;
    wcscpy(S4.path[7], L"Windows");
    wcscpy(S4.path[11], L"::{645FF040-5081-101B-9F08-00AA002F954E}");
}

static int il_count(const void *p, UINT *last)
{
    const BYTE *b = (const BYTE *)p;
    int n = 0;
    *last = 0;
    if (!b) return -1;
    for (;;) {
        USHORT cb;
        memcpy(&cb, b, 2);
        if (!cb || n >= 64) break;
        *last = cb;
        b += cb;
        n++;
    }
    return n;
}

static void il_desc(const void *p, char *o, size_t on)
{
    UINT last = 0;
    if (!p) { snprintf(o, on, "null"); return; }
    int n = il_count(p, &last);
    snprintf(o, on, "n%d,sz%u,last%u", n, p_ILGetSize(p), last);
}

static void il_set(int slot, void *p)
{
    if (S4.pidl[slot]) p_ILFree(S4.pidl[slot]);
    S4.pidl[slot] = p;
}

static void il_path(const void *p, DWORD cch, int fl, char *o, size_t on)
{
    WCHAR buf[MAX_PATH + 8];
    char t[200];
    buf[0] = 0x55AA;
    buf[1] = 0;
    BOOL r = p_SHGetPathFromIDListEx(p, buf, cch, fl);
    if (cch == 0 || buf[0] == 0x55AA) snprintf(t, sizeof(t), "untouched");
    else norm_w(buf, 1, t, sizeof(t));
    snprintf(o, on, "%d,%s", r, t);
}

/* Item ops need an item: parse one of the system paths into the slot first. */
static int item_auto(int it, uint32_t b)
{
    static const int kAuto[6] = { 0, 1, 2, 3, 5, 10 };
    void *o = NULL;
    if (FAILED(p_SHCreateItemFromParsingName(S4.path[kAuto[(b >> 4) % 6]], NULL, &SW_IID_IShellItem, &o))) o = NULL;
    S4.item[it] = o;
    return o != NULL;
}

static void sh_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    HRESULT hr = E_UNEXPECTED;
    char s1[220], s2[120];
    int sa = (int)(a % 4), sb = (int)(b % 4), pi = (int)(c % 12);
    if (op == 0) {
        static const ULONG kIn[4] = { 0, SW_SFGAO_FOLDER | SW_SFGAO_FILESYSTEM, SW_SFGAO_STREAM | SW_SFGAO_LINK | SW_SFGAO_FILESYSANCESTOR, 0xFFFFFFFFu };
        ULONG out = 0xCDCDCDCDu, in = kIn[d % 4];
        void *p = NULL;
        hr = p_SHParseDisplayName(S4.path[pi], NULL, &p, in, (d & 4) ? NULL : &out);
        if (FAILED(hr)) { if (p) p_ILFree(p); p = NULL; }
        il_set(sa, p);
        il_desc(p, s1, sizeof(s1));
        /* only the requested bits are reliable (SFGAO_VALIDATE etc. in 0xFFFFFFFF are request flags) */
        snprintf(v, vn, "parse:%d,%lX>p%d:%08lX:%s:%lX", pi, H(in), sa, H(hr), s1,
                 H((d & 4) ? 0 : (in == 0xFFFFFFFFu ? out & (SW_SFGAO_FOLDER | SW_SFGAO_FILESYSTEM | SW_SFGAO_STREAM | SW_SFGAO_FILESYSANCESTOR) : out & in)));
    } else if (op == 1) {
        void *p = p_ILCreateFromPathW(S4.path[pi]);
        il_set(sa, p);
        il_desc(p, s1, sizeof(s1));
        snprintf(v, vn, "frompath:%d>p%d:%s", pi, sa, s1);
    } else if (op == 2) {
        void *p = !S4.pidl[sa] ? NULL : (d & 1) ? p_ILCloneFirst(S4.pidl[sa]) : p_ILClone(S4.pidl[sa]);
        il_set(sb, p);
        il_desc(p, s1, sizeof(s1));
        snprintf(v, vn, "%s:p%d>p%d:%s", (d & 1) ? "clone1" : "clone", sa, sb, s1);
    } else if (op == 3) {
        const BYTE *p = (const BYTE *)S4.pidl[sa], *l = p ? (const BYTE *)p_ILFindLastID(p) : NULL;
        UINT last = 0;
        int n = il_count(p, &last), idx = -1;
        if (p && l) { /* index of the returned item, counted from the start */
            const BYTE *q = p;
            for (idx = 0; q != l && idx < 64; idx++) { USHORT cb; memcpy(&cb, q, 2); if (!cb) { idx = -2; break; } q += cb; }
        }
        snprintf(v, vn, "lastid:p%d:n%d:%d,%d", sa, n, l != NULL, idx);
    } else if (op == 4) {
        void *p = S4.pidl[sa];
        BOOL r = p ? p_ILRemoveLastID(p) : 7;
        il_desc(p, s1, sizeof(s1));
        snprintf(v, vn, "rmlast:p%d:%d:%s", sa, r, s1);
    } else if (op == 5) {
        int dst = (int)(d % 4);
        void *p = p_ILCombine(S4.pidl[sa], (c & 3) == 3 ? NULL : S4.pidl[sb]);
        il_set(dst, p);
        il_desc(p, s1, sizeof(s1));
        snprintf(v, vn, "combine:p%d,p%d,%d>p%d:%s", sa, sb, (c & 3) == 3, dst, s1);
    } else if (op == 6) {
        const void *x = S4.pidl[sa], *y = S4.pidl[sb];
        int both = x && y;
        BOOL eq = both ? p_ILIsEqual(x, y) : 7, par0 = both ? p_ILIsParent(x, y, FALSE) : 7, par1 = both ? p_ILIsParent(x, y, TRUE) : 7;
        const void *ch = (x && y) ? p_ILFindChild(x, y) : NULL;
        UINT last = 0;
        snprintf(v, vn, "rel:p%d,p%d,%d%d:eq%d:par%d,%d:child%d,%d", sa, sb, x != NULL, y != NULL, eq, par0, par1, ch != NULL,
                 ch ? il_count(ch, &last) : -1);
    } else if (op == 7) {
        static const DWORD kCch[4] = { MAX_PATH, 4, 0, 32 };
        static const int kFl[4] = { 0, 1 /* GPFIDL_ALTNAME */, 2 /* GPFIDL_UNCPRINTER */, 0x80 };
        il_path(S4.pidl[sa], kCch[d % 4], kFl[(d >> 2) % 4], s1, sizeof(s1));
        snprintf(v, vn, "path:p%d,%d,%lu,%d:%s", sa, S4.pidl[sa] != NULL, H(kCch[d % 4]), kFl[(d >> 2) % 4], s1);
    } else if (op == 8 || op == 9) {
        int it = (int)(d % 3);
        void *o = NULL;
        if (op == 8) hr = p_SHCreateItemFromParsingName(S4.path[pi], NULL, &SW_IID_IShellItem, &o);
        else hr = p_SHCreateItemFromIDList(S4.pidl[sa], &SW_IID_IShellItem, &o);
        if (FAILED(hr)) o = NULL;
        com_rel(S4.item[it]);
        S4.item[it] = o;
        snprintf(v, vn, "%s:%d>i%d:%08lX:%d", op == 8 ? "itemparse" : "itemidl", op == 8 ? pi : sa, it, H(hr), o != NULL);
    } else if (op == 14 || op == 16) {
        static const DWORD kKff[7] = { 0, 0x4000 /* DONT_VERIFY */, 0x400 /* DEFAULT_PATH */, 0x1000 /* NO_ALIAS */,
                                       0x200 /* NOT_PARENT_RELATIVE */, 0x7, 0x800 /* DONT_UNEXPAND */ };
        int k = (int)(a % 8);
        DWORD fl = kKff[c % 7];
        if (op == 14) {
            WCHAR *path = NULL;
            hr = p_SHGetKnownFolderPath(&kKf[k], fl, NULL, &path);
            norm_w(path, 1, s1, sizeof(s1));
            if (path) p_CoTaskMemFree(path);
            snprintf(v, vn, "kfpath:%d,%lX:%08lX:%s", k, H(fl), H(hr), s1);
        } else {
            void *p = NULL;
            hr = p_SHGetKnownFolderIDList(&kKf[k], fl, NULL, &p);
            if (FAILED(hr)) { if (p) p_ILFree(p); p = NULL; }
            il_set(sa, p);
            il_desc(p, s2, sizeof(s2));
            il_path(p, MAX_PATH, 0, s1, sizeof(s1));
            snprintf(v, vn, "kfidl:%d,%lX>p%d:%08lX:%s:%s", k, H(fl), sa, H(hr), s2, p ? s1 : "-");
        }
    } else if (op == 15) {
        static const int kCsidl[10] = { 0x24, 0x25, 0x29, 0x14, 0x28, 0x26, 0xFF, 0x24 | 0x4000, 0x11, 0x2B };
        static const DWORD kTy[3] = { 0, 1, 2 };
        WCHAR buf[MAX_PATH + 8];
        int k = (int)(a % 10);
        buf[0] = 0x55AA;
        buf[1] = 0;
        hr = p_SHGetFolderPathW(NULL, kCsidl[k], NULL, kTy[c % 3], buf);
        if (buf[0] == 0x55AA) snprintf(s1, sizeof(s1), "untouched");
        else norm_w(buf, 1, s1, sizeof(s1));
        snprintf(v, vn, "folderpath:%X,%lu:%08lX:%s", kCsidl[k], H(kTy[c % 3]), H(hr), s1);
    } else if (op <= 13 && !S4.item[d % 3] && !item_auto((int)(d % 3), b)) {
        snprintf(v, vn, "item:%lu,i%lu:none", H(op), H(d % 3));
    } else if (op == 10) {
        static const int kSigdn[9] = { 0, (int)0x80018001, (int)0x80028000, (int)0x80031001, (int)0x8004C000, (int)0x80058000,
                                       (int)0x80068000, (int)0x8007C001, (int)0x80080001 };
        void *o = S4.item[d % 3];
        WCHAR *nm = NULL;
        int k = (int)(a % 9);
        hr = VCALL(o, SI_GetDisplayName, PFN_SiName)(o, kSigdn[k], &nm);
        norm_w(nm, 1, s1, sizeof(s1));
        if (nm) p_CoTaskMemFree(nm);
        snprintf(v, vn, "dname:i%lu,%d:%08lX:%s", H(d % 3), k, H(hr), s1);
    } else if (op == 11) {
        static const ULONG kMask[5] = { SW_SFGAO_FOLDER, SW_SFGAO_FILESYSTEM | SW_SFGAO_FILESYSANCESTOR, SW_SFGAO_STREAM | SW_SFGAO_LINK,
                                        SW_SFGAO_FOLDER | SW_SFGAO_FILESYSTEM | SW_SFGAO_STREAM | SW_SFGAO_BROWSABLE, 0 };
        void *o = S4.item[d % 3];
        ULONG at = 0xCDCDCDCDu;
        ULONG m = kMask[a % 5];
        hr = VCALL(o, SI_GetAttributes, PFN_SiAttr)(o, m, &at);
        snprintf(v, vn, "attr:i%lu,%lX:%08lX:%lX", H(d % 3), H(m), H(hr), H(at & m));
    } else if (op == 12) {
        static const DWORD kHint[4] = { 0 /* DISPLAY */, 0x10000000 /* CANONICAL */, 0x20000000 /* TEST_FILESYSPATH_IF_NOT_EQUAL */,
                                        0x80000000u /* ALLFIELDS */ };
        void *o = S4.item[d % 3], *o2 = S4.item[a % 3];
        int ord = 0x7777;
        if (!o2) { snprintf(v, vn, "cmp:i%lu,i%lu:none", H(d % 3), H(a % 3)); return; }
        hr = VCALL(o, SI_Compare, PFN_SiCmp)(o, o2, kHint[c % 4], &ord);
        snprintf(v, vn, "cmp:i%lu,i%lu,%lX:%08lX:%d", H(d % 3), H(a % 3), H(kHint[c % 4]), H(hr), ord < 0 ? -1 : ord > 0 ? 1 : 0);
    } else if (op == 13) {
        void *o = S4.item[d % 3], *par = NULL;
        WCHAR *nm = NULL;
        hr = VCALL(o, SI_GetParent, PFN_SiParent)(o, &par);
        if (FAILED(hr)) par = NULL;
        HRESULT h2 = par ? VCALL(par, SI_GetDisplayName, PFN_SiName)(par, (int)0x80028000, &nm) : E_UNEXPECTED;
        norm_w(nm, 1, s1, sizeof(s1));
        if (nm) p_CoTaskMemFree(nm);
        if (par) { com_rel(S4.item[(d + 1) % 3]); S4.item[(d + 1) % 3] = par; }
        snprintf(v, vn, "parent:i%lu>i%lu:%08lX:%08lX:%s", H(d % 3), H((d + 1) % 3), H(hr), H(h2), s1);
    } else {
        int k = (int)(a % 6);
        void *p = NULL, *o = NULL;
        BOOL r = 7;
        UINT sz = 7;
        switch (k) {
        case 0: hr = p_SHParseDisplayName(NULL, NULL, &p, 0, NULL); break;
        case 1: sz = p_ILGetSize(NULL); p = p_ILClone(NULL); hr = p ? S_OK : S_FALSE; break;
        case 2: p = p_ILCombine(NULL, NULL); hr = p ? S_OK : S_FALSE; break;
        case 3: { WCHAR buf[MAX_PATH]; r = p_SHGetPathFromIDListEx(NULL, buf, MAX_PATH, 0); hr = S_OK; break; }
        case 4: hr = p_SHCreateItemFromParsingName(L"", NULL, &SW_IID_IShellItem, &o); break;
        default: hr = p_SHCreateItemFromIDList(NULL, &SW_IID_IShellItem, &o); break;
        }
        if (p) p_ILFree(p);
        com_rel(o);
        snprintf(v, vn, "shbad:%d:%08lX:%d:%u:%d", k, H(hr), r, sz, o != NULL);
    }
}

static void fuzz_sh_pidl(void)
{
    const uint64_t seed = 0x89045E11D1D10004ULL;
    HMODULE ms = LoadLibraryA("shell32.dll"), mo = LoadLibraryA("ole32.dll");
    int ok;
    LOAD(ms, SHParseDisplayName); LOAD(ms, SHGetPathFromIDListEx); LOAD(ms, ILCombine); LOAD(ms, ILClone); LOAD(ms, ILCloneFirst);
    LOAD(ms, ILFindLastID); LOAD(ms, ILRemoveLastID); LOAD(ms, ILIsEqual); LOAD(ms, ILIsParent); LOAD(ms, ILFindChild); LOAD(ms, ILGetSize);
    LOAD(ms, ILFree); LOAD(ms, ILCreateFromPathW); LOAD(ms, SHCreateItemFromParsingName); LOAD(ms, SHCreateItemFromIDList);
    LOAD(ms, SHGetKnownFolderPath); LOAD(ms, SHGetKnownFolderIDList); LOAD(ms, SHGetFolderPathW); LOAD(mo, CoTaskMemFree);
    LOAD(mo, CoInitializeEx); LOAD(mo, CoUninitialize);
    ok = p_SHParseDisplayName && p_SHGetPathFromIDListEx && p_ILCombine && p_ILClone && p_ILCloneFirst && p_ILFindLastID &&
         p_ILRemoveLastID && p_ILIsEqual && p_ILIsParent && p_ILFindChild && p_ILGetSize && p_ILFree && p_ILCreateFromPathW &&
         p_SHCreateItemFromParsingName && p_SHCreateItemFromIDList && p_SHGetKnownFolderPath && p_SHGetKnownFolderIDList &&
         p_SHGetFolderPathW && p_CoTaskMemFree && p_CoInitializeEx && p_CoUninitialize;
    HRESULT hi = ok ? p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) : E_FAIL;
    memset(&S4, 0, sizeof(S4));
    sh_paths();
    run_domain("sh_pidl", seed, 18, ok, ms ? "noapi" : "nodll", sh_step);
    for (int i = 0; i < 3; i++) com_clear(&S4.item[i]);
    for (int i = 0; i < 4; i++) il_set(i, NULL);
    if (SUCCEEDED(hi)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 5: advapi32 SIDs, ACLs, security descriptors, SDDL and AccessCheck (200 steps)
 * ========================================================================= */
/* SIDs, the ACL and the absolute SD live in static buffers this domain owns. AccessCheck runs only on descriptors whose
 * SIDs cannot be in the runner's token (Everyone, NULL, CREATOR OWNER and a made-up domain account), so its result
 * never depends on who runs the pack; any other descriptor logs "tokdep". The user's SID is never logged. */
static BOOL (WINAPI *p_AllocateAndInitializeSid)(SID_IDENTIFIER_AUTHORITY *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                                                 PSID *);
static PVOID (WINAPI *p_FreeSid)(PSID);
static BOOL (WINAPI *p_EqualSid)(PSID, PSID);
static BOOL (WINAPI *p_EqualPrefixSid)(PSID, PSID);
static DWORD (WINAPI *p_GetLengthSid)(PSID);
static BOOL (WINAPI *p_IsValidSid)(PSID);
static BOOL (WINAPI *p_CopySid)(DWORD, PSID, PSID);
static PUCHAR (WINAPI *p_GetSidSubAuthorityCount)(PSID);
static PDWORD (WINAPI *p_GetSidSubAuthority)(PSID, DWORD);
static BOOL (WINAPI *p_ConvertSidToStringSidW)(PSID, WCHAR **);
static BOOL (WINAPI *p_ConvertStringSidToSidW)(const WCHAR *, PSID *);
static BOOL (WINAPI *p_ConvertSecurityDescriptorToStringSecurityDescriptorW)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, WCHAR **,
                                                                            ULONG *);
static BOOL (WINAPI *p_ConvertStringSecurityDescriptorToSecurityDescriptorW)(const WCHAR *, DWORD, PSECURITY_DESCRIPTOR *, ULONG *);
static BOOL (WINAPI *p_InitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
static BOOL (WINAPI *p_SetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static BOOL (WINAPI *p_MakeSelfRelativeSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *);
static BOOL (WINAPI *p_MakeAbsoluteSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *, PACL, DWORD *, PACL, DWORD *, PSID, DWORD *, PSID,
                                       DWORD *);
static BOOL (WINAPI *p_IsValidSecurityDescriptor)(PSECURITY_DESCRIPTOR);
static DWORD (WINAPI *p_GetSecurityDescriptorLength)(PSECURITY_DESCRIPTOR);
static BOOL (WINAPI *p_GetSecurityDescriptorControl)(PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL *, DWORD *);
static BOOL (WINAPI *p_InitializeAcl)(PACL, DWORD, DWORD);
static BOOL (WINAPI *p_AddAccessAllowedAce)(PACL, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAccessDeniedAce)(PACL, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAccessAllowedAceEx)(PACL, DWORD, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_GetAclInformation)(PACL, void *, DWORD, ACL_INFORMATION_CLASS);
static BOOL (WINAPI *p_IsValidAcl)(PACL);
static BOOL (WINAPI *p_GetAce)(PACL, DWORD, void **);
static BOOL (WINAPI *p_DeleteAce)(PACL, DWORD);
static BOOL (WINAPI *p_AccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, GENERIC_MAPPING *, PRIVILEGE_SET *, DWORD *, DWORD *, BOOL *);
static void (WINAPI *p_MapGenericMask)(DWORD *, GENERIC_MAPPING *);
static BOOL (WINAPI *p_OpenProcessToken)(HANDLE, DWORD, HANDLE *);
static BOOL (WINAPI *p_DuplicateToken)(HANDLE, SECURITY_IMPERSONATION_LEVEL, HANDLE *);
static void (WINAPI *p_BuildExplicitAccessWithNameW)(EXPLICIT_ACCESS_W *, WCHAR *, DWORD, ACCESS_MODE, DWORD);
static void (WINAPI *p_BuildTrusteeWithSidW)(TRUSTEE_W *, PSID);
static DWORD (WINAPI *p_SetEntriesInAclW)(ULONG, EXPLICIT_ACCESS_W *, PACL, PACL *);

#define SW_SIDMAX 68
static struct {
    BYTE sid[4][SW_SIDMAX];
    int sid_ok[4], sid_neutral[4];
    union { ACL acl; BYTE b[4096]; } acl;
    int acl_ok, acl_neutral;
    union { SECURITY_DESCRIPTOR sd; BYTE b[64]; } abs;
    int abs_ok, abs_own, abs_grp, abs_dk;
    BYTE rel[1024];
    int rel_ok, rel_neutral;
    HANDLE imp, prim;
    BYTE nsid[4][SW_SIDMAX];  /* kNeutral as binary SIDs */
    int nsid_ok;
} A5;

static const BYTE kBadSid[12] = { 9, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0 };
static const WCHAR *const kNeutral[4] = { L"S-1-1-0", L"S-1-0-0", L"S-1-3-0", L"S-1-5-21-1-2-3-500" };

static void sid_str(PSID s, char *o, size_t on)
{
    WCHAR *w = NULL;
    if (!p_ConvertSidToStringSidW(s, &w)) { snprintf(o, on, "e%lu", H(GetLastError())); return; }
    w2a(w, 96, o, on);
    LocalFree(w);
}

static int sid_is_neutral(PSID s)
{
    WCHAR *w = NULL;
    int r = 0;
    if (!p_ConvertSidToStringSidW(s, &w)) return 0;
    for (int i = 0; i < 4; i++) if (!wcscmp(w, kNeutral[i])) r = 1;
    LocalFree(w);
    return r;
}

static void sid_put(int slot, PSID s)
{
    A5.sid_ok[slot] = 0;
    if (s && p_IsValidSid(s) && p_GetLengthSid(s) <= SW_SIDMAX && p_CopySid(SW_SIDMAX, A5.sid[slot], s)) {
        A5.sid_ok[slot] = 1;
        A5.sid_neutral[slot] = sid_is_neutral(A5.sid[slot]);
    }
}

static PSID sid_pick(uint32_t s) { return (s % 5) == 4 ? (PSID)kBadSid : (PSID)A5.sid[s % 4]; }
static int sid_pick_ok(uint32_t s) { return (s % 5) != 4 && A5.sid_ok[s % 4]; }
static int sid_pick_neutral(uint32_t s) { return (s % 5) != 4 && A5.sid_ok[s % 4] && A5.sid_neutral[s % 4]; }

/* The absolute SD points at the live SID slots and ACL, so its neutrality is judged on their current contents. */
static int abs_neutral(void)
{
    int o = A5.abs_own, g = A5.abs_grp;
    return o < 4 && A5.sid_ok[o] && A5.sid_neutral[o] && g < 4 && A5.sid_ok[g] && A5.sid_neutral[g] &&
           (A5.abs_dk != 0 || !A5.acl_ok || A5.acl_neutral);
}

static void sd_str(PSECURITY_DESCRIPTOR sd, SECURITY_INFORMATION si, char *o, size_t on)
{
    WCHAR *w = NULL;
    ULONG len = 0;
    char t[200];
    SetLastError(0);
    BOOL r = p_ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, si, &w, &len);
    DWORD e = r ? 0 : GetLastError();
    w2a(w, 190, t, sizeof(t));
    snprintf(o, on, "%d,e%lu,l%lu:%s", r, H(e), H(r ? len : 0), w ? t : "-");
    if (w) LocalFree(w);
}

static void acl_info(PACL acl, char *o, size_t on)
{
    ACL_SIZE_INFORMATION si;
    memset(&si, 0, sizeof(si));
    BOOL r = p_GetAclInformation(acl, &si, sizeof(si), AclSizeInformation);
    snprintf(o, on, "%d:n%lu,u%lu,f%lu,v%d", r, H(si.AceCount), H(si.AclBytesInUse), H(si.AclBytesFree), p_IsValidAcl(acl));
}

static const WCHAR *const kSddl[14] = {
    L"O:BAG:SYD:(A;;GA;;;WD)", L"D:P(D;OICI;GA;;;S-1-5-21-1-2-3-500)(A;;0x1200a9;;;WD)", L"S:(ML;;NW;;;LW)", L"D:(A;;XX;;;WD)", L"",
    L"O:", L"D:AI(A;ID;FA;;;SY)(A;OICIID;GR;;;BU)", L"O:WDG:S-1-0-0D:(D;;WD;;;WD)(A;;FA;;;WD)",
    L"D:(A;;KA;;;BA)(A;;KR;;;AU)S:(AU;SAFA;WDWO;;;WD)", L"G:S-1-5-32-545D:NO_ACCESS_CONTROL", L"O:S-1-5-21-1-2-3-500G:WDD:(A;;0x3;;;WD)",
    L"O:XXG:SY", L"D:(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)", L"O:WDG:WDD:(A;;GA;;;WD) ",
};
/* descriptors whose SIDs are all token-independent (see the domain comment) */
static const int kSddlNeutral[14] = { 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1 };

static void sec_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[240], s2[96];
    int sa = (int)(a % 4);
    BOOL r = 7, r2 = 7;
    DWORD e = 0;
    if (op == 0) {
        static const BYTE kAuth[7][6] = { { 0, 0, 0, 0, 0, 0 }, { 0, 0, 0, 0, 0, 1 }, { 0, 0, 0, 0, 0, 2 }, { 0, 0, 0, 0, 0, 3 },
                                          { 0, 0, 0, 0, 0, 5 }, { 0, 0, 0, 0, 0, 16 }, { 1, 2, 3, 4, 5, 6 } };
        static const DWORD kSub[8] = { 0, 18, 32, 544, 545, 21, 0xFFFFFFFFu, 12288 };
        SID_IDENTIFIER_AUTHORITY au;
        PSID s = NULL;
        BYTE n = (BYTE)(c % 10);
        DWORD sub[8];
        memcpy(au.Value, kAuth[b % 7], 6);
        for (int i = 0; i < 8; i++) sub[i] = kSub[(d >> (i * 2)) % 8];
        SetLastError(0);
        r = p_AllocateAndInitializeSid(&au, n, sub[0], sub[1], sub[2], sub[3], sub[4], sub[5], sub[6], sub[7], &s);
        e = r ? 0 : GetLastError();
        if (r && s) {
            sid_put(sa, s);
            p_FreeSid(s);
        }
        if (r && s && A5.sid_ok[sa]) sid_str(A5.sid[sa], s1, sizeof(s1));
        else snprintf(s1, sizeof(s1), "-");
        snprintf(v, vn, "alloc:%lu,%u,%lX>s%d:%d,e%lu:%s", H(b % 7), n, H(d & 0xFFFF), sa, r, H(e), s1);
    } else if (op == 1) {
        static const WCHAR *const kSs[16] = { L"S-1-5-32-544", L"BA", L"WD", L"SY", L"S-1-5-21-1-2-3-500", L"s-1-1-0", L"S-1",
                                              L"S-1-5-", L"", L"X", L"S-1-0x5-18", L"S-1-5-32-544-", L"S-1-16-12288", L"CO",
                                              L"S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15", L"S-2-5-18" };
        PSID s = NULL;
        uint32_t i = c % 16;
        SetLastError(0);
        r = p_ConvertStringSidToSidW(kSs[i], &s);
        e = r ? 0 : GetLastError();
        if (r && s) sid_put(sa, s);
        if (r && s) sid_str(s, s1, sizeof(s1));
        else snprintf(s1, sizeof(s1), "-");
        if (s) LocalFree(s);
        snprintf(v, vn, "strsid:%lu>s%d:%d,e%lu:%s", H(i), sa, r, H(e), s1);
    } else if (op == 2) {
        PSID s = sid_pick(b);
        if ((b % 5) != 4 && !A5.sid_ok[b % 4]) { snprintf(v, vn, "sidinfo:s%lu:empty", H(b % 5)); return; }
        r = p_IsValidSid(s);
        if (!r) { snprintf(v, vn, "sidinfo:s%lu:valid0", H(b % 5)); return; }
        BYTE n = *p_GetSidSubAuthorityCount(s);
        DWORD last = n ? *p_GetSidSubAuthority(s, n - 1u) : 0;
        snprintf(v, vn, "sidinfo:s%lu:valid1,len%lu,n%u,last%lu", H(b % 5), H(p_GetLengthSid(s)), n, H(last));
    } else if (op == 3) {
        int ok1 = sid_pick_ok(a) || (a % 5) == 4, ok2 = sid_pick_ok(b) || (b % 5) == 4;
        if (!ok1 || !ok2) { snprintf(v, vn, "sideq:empty"); return; }
        SetLastError(0);
        r = p_EqualSid(sid_pick(a), sid_pick(b));
        e = GetLastError();
        SetLastError(0);
        r2 = p_EqualPrefixSid(sid_pick(a), sid_pick(b));
        snprintf(v, vn, "sideq:s%lu,s%lu:%d,e%lu:%d,e%lu", H(a % 5), H(b % 5), r, H(e), r2, H(GetLastError()));
    } else if (op == 4) {
        BYTE buf[SW_SIDMAX + 8];
        if (!A5.sid_ok[sa]) { snprintf(v, vn, "copysid:s%d:empty", sa); return; }
        DWORD need = p_GetLengthSid(A5.sid[sa]);
        DWORD kLen[5] = { 0, 8, need - 1, need, SW_SIDMAX };
        DWORD len = kLen[c % 5];
        memset(buf, 0xCC, sizeof(buf));
        SetLastError(0);
        r = p_CopySid(len, buf, A5.sid[sa]);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "copysid:s%d,l%lu:%d,e%lu:%d", sa, H(c % 5), r, H(e), r ? p_EqualSid(buf, A5.sid[sa]) : -1);
    } else if (op == 5) {
        static const DWORD kSz[7] = { 8, 4, 64, 256, 4096, 70000, 7 };
        static const DWORD kRev[4] = { ACL_REVISION, ACL_REVISION_DS, 1, 5 };
        SetLastError(0);
        r = p_InitializeAcl(&A5.acl.acl, kSz[c % 7], kRev[d % 4]);
        e = r ? 0 : GetLastError();
        A5.acl_ok = r;
        A5.acl_neutral = 1;
        acl_info(&A5.acl.acl, s1, sizeof(s1));
        snprintf(v, vn, "initacl:%lu,%lu:%d,e%lu:%s", H(kSz[c % 7]), H(kRev[d % 4]), r, H(e), r ? s1 : "-");
    } else if (op == 6) {
        static const DWORD kMask[6] = { GENERIC_ALL, 0x1, 0x2, 0x1F01FF, 0x20000, 0 };
        static const DWORD kFl[5] = { 0, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE, INHERITED_ACE, 0x80 };
        static const DWORD kRev[3] = { ACL_REVISION, ACL_REVISION_DS, 9 };
        int k = (int)(c % 3);
        DWORD m = kMask[(c >> 2) % 6], rev = kRev[(d >> 4) % 3];
        if (!A5.acl_ok) { snprintf(v, vn, "addace:noacl"); return; }
        if (!sid_pick_ok(b) && (b % 5) != 4) { snprintf(v, vn, "addace:nosid"); return; }
        PSID s = sid_pick(b);
        SetLastError(0);
        if (k == 0) r = p_AddAccessAllowedAce(&A5.acl.acl, rev, m, s);
        else if (k == 1) r = p_AddAccessDeniedAce(&A5.acl.acl, rev, m, s);
        else r = p_AddAccessAllowedAceEx(&A5.acl.acl, rev, kFl[d % 5], m, s);
        e = r ? 0 : GetLastError();
        if (r && !sid_pick_neutral(b)) A5.acl_neutral = 0;
        acl_info(&A5.acl.acl, s1, sizeof(s1));
        snprintf(v, vn, "addace:%d,%lX,%lu,s%lu,f%lu:%d,e%lu:%s", k, H(m), H(rev), H(b % 5), H(k == 2 ? d % 5 : 0), r, H(e), s1);
    } else if (op == 7) {
        void *ace = NULL;
        DWORD idx = c % 5;
        if (!A5.acl_ok) { snprintf(v, vn, "getace:noacl"); return; }
        SetLastError(0);
        r = p_GetAce(&A5.acl.acl, idx, &ace);
        e = r ? 0 : GetLastError();
        if (r && ace) {
            ACE_HEADER hd;
            DWORD mask;
            memcpy(&hd, ace, sizeof(hd));
            memcpy(&mask, (BYTE *)ace + 4, 4);
            snprintf(s1, sizeof(s1), "t%u,f%X,sz%u,m%lX", hd.AceType, hd.AceFlags, hd.AceSize, H(mask));
        } else snprintf(s1, sizeof(s1), "-");
        if (d & 1) {
            SetLastError(0);
            r2 = p_DeleteAce(&A5.acl.acl, idx);
            snprintf(s2, sizeof(s2), "del%d,e%lu", r2, H(r2 ? 0 : GetLastError()));
        } else snprintf(s2, sizeof(s2), "keep");
        char t[64];
        acl_info(&A5.acl.acl, t, sizeof(t));
        snprintf(v, vn, "getace:%lu:%d,e%lu:%s:%s:%s", H(idx), r, H(e), s1, s2, t);
    } else if (op == 8) {
        DWORD rev = (c & 7) == 7 ? 2 : SECURITY_DESCRIPTOR_REVISION;
        SECURITY_DESCRIPTOR_CONTROL ctl = 0;
        DWORD srev = 0;
        int own = (int)(b % 6), grp = (int)((b >> 3) % 6), dk = (int)(d % 3);
        BOOL r3, r4, r5;
        SetLastError(0);
        r = p_InitializeSecurityDescriptor(&A5.abs.sd, rev);
        e = r ? 0 : GetLastError();
        /* owner/group 0-3: SID slots (if filled), 4: bad SID, 5: none */
        r2 = p_SetSecurityDescriptorOwner(&A5.abs.sd, own == 5 || (own < 4 && !A5.sid_ok[own]) ? NULL : sid_pick((uint32_t)own), (c >> 3) & 1);
        r3 = p_SetSecurityDescriptorGroup(&A5.abs.sd, grp == 5 || (grp < 4 && !A5.sid_ok[grp]) ? NULL : sid_pick((uint32_t)grp), (c >> 4) & 1);
        r4 = p_SetSecurityDescriptorDacl(&A5.abs.sd, dk != 2, dk == 0 && A5.acl_ok ? &A5.acl.acl : NULL, (c >> 5) & 1);
        r5 = p_GetSecurityDescriptorControl(&A5.abs.sd, &ctl, &srev);
        A5.abs_ok = r;
        A5.abs_own = own;
        A5.abs_grp = grp;
        A5.abs_dk = dk;
        snprintf(v, vn, "absd:%lu,o%d,g%d,d%d,%lX:%d,e%lu:%d%d%d:%d,%X,%lu:v%d,l%lu", H(rev), own, grp, dk, H((c >> 3) & 7), r, H(e), r2,
                 r3, r4, r5, ctl, H(srev), p_IsValidSecurityDescriptor(&A5.abs.sd), H(p_GetSecurityDescriptorLength(&A5.abs.sd)));
    } else if (op == 9) {
        static const SECURITY_INFORMATION kSi[6] = { OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                                     DACL_SECURITY_INFORMATION, 0, SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                                                     0x1F, OWNER_SECURITY_INFORMATION };
        int rel = (int)(b & 1);
        if (rel ? !A5.rel_ok : !A5.abs_ok) { snprintf(v, vn, "tosddl:%d:empty", rel); return; }
        sd_str(rel ? (PSECURITY_DESCRIPTOR)A5.rel : (PSECURITY_DESCRIPTOR)&A5.abs.sd, kSi[c % 6], s1, sizeof(s1));
        snprintf(v, vn, "tosddl:%d,%lX:%s", rel, H(kSi[c % 6]), s1);
    } else if (op == 10) {
        PSECURITY_DESCRIPTOR sd = NULL;
        ULONG len = 0;
        uint32_t i = c % 14;
        DWORD rev = (d & 7) == 7 ? 2 : SDDL_REVISION_1;
        SetLastError(0);
        r = p_ConvertStringSecurityDescriptorToSecurityDescriptorW(kSddl[i], rev, &sd, (d & 8) ? NULL : &len);
        e = r ? 0 : GetLastError();
        if (r && sd) {
            DWORD l2 = p_GetSecurityDescriptorLength(sd);
            if (l2 <= sizeof(A5.rel)) {
                memcpy(A5.rel, sd, l2);
                A5.rel_ok = 1;
                A5.rel_neutral = kSddlNeutral[i];
            }
            sd_str(sd, 0x1F, s1, sizeof(s1));
            LocalFree(sd);
        } else snprintf(s1, sizeof(s1), "-");
        snprintf(v, vn, "fromsddl:%lu,%lu,%d:%d,e%lu,l%lu:%s", H(i), H(rev), !(d & 8), r, H(e), H(len), s1);
    } else if (op == 11) {
        BYTE buf[1024];
        int src = (int)(b & 1);
        DWORD need = 0;
        PSECURITY_DESCRIPTOR in = src ? (PSECURITY_DESCRIPTOR)A5.rel : (PSECURITY_DESCRIPTOR)&A5.abs.sd;
        if (src ? !A5.rel_ok : !A5.abs_ok) { snprintf(v, vn, "mkrel:%d:empty", src); return; }
        SetLastError(0);
        r = p_MakeSelfRelativeSD(in, buf, &need);
        e = r ? 0 : GetLastError();
        DWORD len = need;
        SetLastError(0);
        if (len && len <= sizeof(buf)) r2 = p_MakeSelfRelativeSD(in, buf, &len);
        DWORD e2 = r2 == TRUE ? 0 : GetLastError();
        if (r2 == TRUE && !src) {
            memcpy(A5.rel, buf, len);
            A5.rel_ok = 1;
            A5.rel_neutral = abs_neutral();
            sd_str(buf, 0x7, s1, sizeof(s1));
        } else snprintf(s1, sizeof(s1), "-");
        snprintf(v, vn, "mkrel:%d:%d,e%lu,need%lu:%d,e%lu:%s", src, r, H(e), H(need), r2, H(e2), s1);
    } else if (op == 12) {
        union { SECURITY_DESCRIPTOR sd; BYTE b[64]; } ab;
        BYTE dacl[1024], sacl[1024], own[SW_SIDMAX], grp[SW_SIDMAX];
        DWORD la = 0, ld = 0, ls = 0, lo = 0, lg = 0;
        if (!A5.rel_ok) { snprintf(v, vn, "mkabs:empty"); return; }
        SetLastError(0);
        r = p_MakeAbsoluteSD(A5.rel, &ab.sd, &la, NULL, &ld, NULL, &ls, NULL, &lo, NULL, &lg);
        e = r ? 0 : GetLastError();
        snprintf(s2, sizeof(s2), "%lu,%lu,%lu,%lu,%lu", H(la), H(ld), H(ls), H(lo), H(lg));
        if (la <= sizeof(ab) && ld <= sizeof(dacl) && ls <= sizeof(sacl) && lo <= SW_SIDMAX && lg <= SW_SIDMAX) {
            if (c & 1) la = 0; /* too small: must fail with ERROR_INSUFFICIENT_BUFFER */
            SetLastError(0);
            r2 = p_MakeAbsoluteSD(A5.rel, &ab.sd, &la, (PACL)dacl, &ld, (PACL)sacl, &ls, own, &lo, grp, &lg);
            if (r2) sd_str(&ab.sd, 0x1F, s1, sizeof(s1));
            else snprintf(s1, sizeof(s1), "e%lu", H(GetLastError()));
        } else snprintf(s1, sizeof(s1), "big");
        snprintf(v, vn, "mkabs:%lu:%d,e%lu:%s:%d:%s", H(c & 1), r, H(e), s2, r2, s1);
    } else if (op == 13 && (d & 3) && A5.nsid_ok) {
        /* fresh token-independent descriptor: owner/group and up to 3 ALLOW/DENY ACEs over the neutral SIDs */
        static const DWORD kDes[10] = { GENERIC_READ, GENERIC_ALL, MAXIMUM_ALLOWED, 0x1, 0x2, 0x3, READ_CONTROL, WRITE_DAC, 0, 0x7 };
        static const DWORD kAm[4] = { 0x1, 0x2, 0x1F01FF, 0x20001 };
        GENERIC_MAPPING gm = { 0x20001, 0x20002, 0x20004, 0x1F01FF };
        union { PRIVILEGE_SET ps; BYTE b[256]; } priv;
        union { SECURITY_DESCRIPTOR sd; BYTE b[64]; } sd;
        union { ACL acl; BYTE b[512]; } acl;
        int n = (int)(c % 4), dmode = (int)((d >> 4) % 8), map = (int)((d >> 7) & 1);
        DWORD des = kDes[(c >> 2) % 10], granted = 0xCDCDCDCDu, plen = sizeof(priv);
        BOOL status = 7;
        p_InitializeAcl(&acl.acl, sizeof(acl), ACL_REVISION);
        for (int i = 0; i < n; i++) {
            uint32_t x = (a >> (i * 5)) & 0x1F;
            PSID s = A5.nsid[(x >> 1) & 3];
            if (x & 1) p_AddAccessDeniedAce(&acl.acl, ACL_REVISION, kAm[(x >> 3) & 3], s);
            else p_AddAccessAllowedAce(&acl.acl, ACL_REVISION, kAm[(x >> 3) & 3], s);
        }
        p_InitializeSecurityDescriptor(&sd.sd, SECURITY_DESCRIPTOR_REVISION);
        p_SetSecurityDescriptorOwner(&sd.sd, A5.nsid[b % 4], FALSE);
        p_SetSecurityDescriptorGroup(&sd.sd, A5.nsid[(b >> 2) % 4], FALSE);
        p_SetSecurityDescriptorDacl(&sd.sd, dmode != 7, dmode == 7 ? NULL : &acl.acl, FALSE);
        if (map) p_MapGenericMask(&des, &gm);
        SetLastError(0);
        r = p_AccessCheck(&sd.sd, A5.imp, des, &gm, &priv.ps, &plen, &granted, &status);
        e = r ? 0 : GetLastError();
        sd_str(&sd.sd, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, s1, 160);
        snprintf(v, vn, "access2:%lX,m%d,n%d,d%d:%d,e%lu:%lX,%d:%s", H(des), map, n, dmode == 7, r, H(e), H(r ? granted : 0),
                 r ? status : -1, s1);
    } else if (op == 13) {
        static const DWORD kDes[10] = { GENERIC_READ, GENERIC_ALL, MAXIMUM_ALLOWED, 0x1, 0x2, 0x3, READ_CONTROL, WRITE_DAC, 0, 0x7 };
        GENERIC_MAPPING gm = { 0x20001, 0x20002, 0x20004, 0x1F01FF };
        union { PRIVILEGE_SET ps; BYTE b[256]; } priv;
        int rel = (int)(b & 1), map = (int)((b >> 1) & 1), tk = (int)((d % 8) == 7), shortps = (int)((d % 8) == 6);
        DWORD des = kDes[c % 10], granted = 0xCDCDCDCDu, plen = shortps ? 0 : sizeof(priv);
        BOOL status = 7;
        if (rel ? !A5.rel_ok : !A5.abs_ok) { snprintf(v, vn, "access:%d:empty", rel); return; }
        if (!(rel ? A5.rel_neutral : abs_neutral())) { snprintf(v, vn, "access:%d:tokdep", rel); return; }
        if (map) p_MapGenericMask(&des, &gm);
        SetLastError(0);
        r = p_AccessCheck(rel ? (PSECURITY_DESCRIPTOR)A5.rel : (PSECURITY_DESCRIPTOR)&A5.abs.sd, tk ? A5.prim : A5.imp, des, &gm, &priv.ps,
                          &plen, &granted, &status);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "access:%d,%lX,m%d,t%d,p%d:%d,e%lu:%lX,%d", rel, H(des), map, tk, shortps, r, H(e), H(r ? granted : 0), r ? status : -1);
    } else if (op == 14) {
        static const DWORD kGm[6] = { GENERIC_READ, GENERIC_WRITE | 0x10, GENERIC_EXECUTE | GENERIC_ALL, 0xF0000000u, 0x1, MAXIMUM_ALLOWED };
        GENERIC_MAPPING gm = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
        DWORD m = kGm[c % 6];
        p_MapGenericMask(&m, &gm);
        snprintf(v, vn, "mapgeneric:%lX:%lX", H(kGm[c % 6]), H(m));
    } else if (op == 15) {
        static const WCHAR *const kName[3] = { L"Everyone", L"NoSuchAccountSw89", L"CREATOR OWNER" };
        static const ACCESS_MODE kMode[5] = { GRANT_ACCESS, SET_ACCESS, DENY_ACCESS, REVOKE_ACCESS, (ACCESS_MODE)9 };
        EXPLICIT_ACCESS_W ea[2];
        PACL out = NULL;
        int n = 1 + (int)(a % 2);
        memset(ea, 0, sizeof(ea));
        for (int i = 0; i < n; i++) {
            uint32_t s = (b >> (i * 6)) & 0x3F;
            ACCESS_MODE mode = kMode[(s >> 2) % 5];
            DWORD inh = (s & 32) ? SUB_CONTAINERS_AND_OBJECTS_INHERIT : NO_INHERITANCE;
            if ((s & 3) == 3 && sid_pick_ok(c)) {
                ea[i].grfAccessPermissions = 0x1200A9;
                ea[i].grfAccessMode = mode;
                ea[i].grfInheritance = inh;
                p_BuildTrusteeWithSidW(&ea[i].Trustee, A5.sid[c % 4]);
            } else {
                p_BuildExplicitAccessWithNameW(&ea[i], (WCHAR *)kName[(s & 3) % 3], (s & 16) ? GENERIC_READ : 0x1F01FF, mode, inh);
            }
        }
        int useold = (int)(d & 1) && A5.acl_ok;
        e = p_SetEntriesInAclW((ULONG)n, ea, useold ? &A5.acl.acl : NULL, &out);
        if (e == ERROR_SUCCESS && out) {
            union { SECURITY_DESCRIPTOR sd; BYTE b[64]; } tmp;
            p_InitializeSecurityDescriptor(&tmp.sd, SECURITY_DESCRIPTOR_REVISION);
            p_SetSecurityDescriptorDacl(&tmp.sd, TRUE, out, FALSE);
            sd_str(&tmp.sd, DACL_SECURITY_INFORMATION, s1, sizeof(s1));
        } else snprintf(s1, sizeof(s1), "-");
        if (out) LocalFree(out);
        snprintf(v, vn, "setentries:%d,%lX,s%lu,o%d:e%lu:%s", n, H(b & 0xFFF), H(c % 4), useold, H(e), s1);
    } else {
        int k = (int)(a % 7);
        WCHAR *w = NULL;
        PSID s = NULL;
        PSECURITY_DESCRIPTOR sd = NULL;
        SetLastError(0);
        switch (k) {
        case 0: r = p_IsValidSid((PSID)kBadSid); break;
        case 1: r = p_ConvertSidToStringSidW((PSID)kBadSid, &w); break;
        case 2: r = p_ConvertStringSidToSidW(NULL, &s); break;
        case 3: r = p_ConvertStringSecurityDescriptorToSecurityDescriptorW(NULL, SDDL_REVISION_1, &sd, NULL); break;
        case 4: r = p_IsValidAcl((PACL)kBadSid); break;
        case 5: r = p_EqualSid((PSID)kBadSid, (PSID)kBadSid); break;
        default: { union { SECURITY_DESCRIPTOR sd; BYTE b[64]; } t; memset(&t, 0, sizeof(t)); r = p_IsValidSecurityDescriptor(&t.sd); break; }
        }
        e = GetLastError();
        if (w) LocalFree(w);
        if (s) LocalFree(s);
        if (sd) LocalFree(sd);
        snprintf(v, vn, "secbad:%d:%d,e%lu", k, r, H(r ? 0 : e));
    }
}

static void fuzz_sec_auth(void)
{
    const uint64_t seed = 0x89055EC0A0C40005ULL;
    HMODULE m = LoadLibraryA("advapi32.dll");
    HANDLE tok = NULL;
    int ok;
    LOAD(m, AllocateAndInitializeSid); LOAD(m, FreeSid); LOAD(m, EqualSid); LOAD(m, EqualPrefixSid); LOAD(m, GetLengthSid);
    LOAD(m, IsValidSid); LOAD(m, CopySid); LOAD(m, GetSidSubAuthorityCount); LOAD(m, GetSidSubAuthority); LOAD(m, ConvertSidToStringSidW);
    LOAD(m, ConvertStringSidToSidW); LOAD(m, ConvertSecurityDescriptorToStringSecurityDescriptorW);
    LOAD(m, ConvertStringSecurityDescriptorToSecurityDescriptorW); LOAD(m, InitializeSecurityDescriptor); LOAD(m, SetSecurityDescriptorDacl);
    LOAD(m, SetSecurityDescriptorOwner); LOAD(m, SetSecurityDescriptorGroup); LOAD(m, MakeSelfRelativeSD); LOAD(m, MakeAbsoluteSD);
    LOAD(m, IsValidSecurityDescriptor); LOAD(m, GetSecurityDescriptorLength); LOAD(m, GetSecurityDescriptorControl); LOAD(m, InitializeAcl);
    LOAD(m, AddAccessAllowedAce); LOAD(m, AddAccessDeniedAce); LOAD(m, AddAccessAllowedAceEx); LOAD(m, GetAclInformation); LOAD(m, IsValidAcl);
    LOAD(m, GetAce); LOAD(m, DeleteAce); LOAD(m, AccessCheck); LOAD(m, MapGenericMask); LOAD(m, OpenProcessToken); LOAD(m, DuplicateToken);
    LOAD(m, BuildExplicitAccessWithNameW); LOAD(m, BuildTrusteeWithSidW); LOAD(m, SetEntriesInAclW);
    ok = p_AllocateAndInitializeSid && p_FreeSid && p_EqualSid && p_EqualPrefixSid && p_GetLengthSid && p_IsValidSid && p_CopySid &&
         p_GetSidSubAuthorityCount && p_GetSidSubAuthority && p_ConvertSidToStringSidW && p_ConvertStringSidToSidW &&
         p_ConvertSecurityDescriptorToStringSecurityDescriptorW && p_ConvertStringSecurityDescriptorToSecurityDescriptorW &&
         p_InitializeSecurityDescriptor && p_SetSecurityDescriptorDacl && p_SetSecurityDescriptorOwner && p_SetSecurityDescriptorGroup &&
         p_MakeSelfRelativeSD && p_MakeAbsoluteSD && p_IsValidSecurityDescriptor && p_GetSecurityDescriptorLength &&
         p_GetSecurityDescriptorControl && p_InitializeAcl && p_AddAccessAllowedAce && p_AddAccessDeniedAce && p_AddAccessAllowedAceEx &&
         p_GetAclInformation && p_IsValidAcl && p_GetAce && p_DeleteAce && p_AccessCheck && p_MapGenericMask && p_OpenProcessToken &&
         p_DuplicateToken && p_BuildExplicitAccessWithNameW && p_BuildTrusteeWithSidW && p_SetEntriesInAclW;
    memset(&A5, 0, sizeof(A5));
    if (ok && p_OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &tok)) {
        A5.prim = tok;
        if (!p_DuplicateToken(tok, SecurityImpersonation, &A5.imp)) A5.imp = NULL;
    }
    A5.nsid_ok = ok;
    for (int i = 0; ok && i < 4; i++) {
        PSID s = NULL;
        if (!p_ConvertStringSidToSidW(kNeutral[i], &s) || !s || !p_CopySid(SW_SIDMAX, A5.nsid[i], s)) A5.nsid_ok = 0;
        if (s) LocalFree(s);
    }
    run_domain("sec_auth", seed, 17, ok, m ? "noapi" : "nodll", sec_step);
    if (A5.imp) CloseHandle(A5.imp);
    if (A5.prim) CloseHandle(A5.prim);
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
    printf("# sweep89_oracle: 5 stateful RPC-UUID-Binding/OLE-Storage-PropertySets/XmlLite-MSXML/Shell-PIDL-KnownFolder/"
           "Advapi-SID-ACL-SDDL fuzzers x 200 steps = 1000 transitions\n");
    norm_init();
    fuzz_rpc_ndr();
    fuzz_com_stg();
    fuzz_xml_ms();
    fuzz_sh_pidl();
    fuzz_sec_auth();
    fflush(stdout);
    return 0;
}
