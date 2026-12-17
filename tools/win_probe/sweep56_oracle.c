/*
 * sweep56_oracle.c - Sweep Pack 56: Multi-Step Core & Satellite Library Fuzzer #22
 *
 * Covers RPC/NDR, NetAPI/MPR, activation contexts/version info, PSAPI/Toolhelp/NT process
 * introspection and DPAPI/normalization/IDN/console entry points (200 x 5 = 1,000 steps):
 *   1. fuzz.rpc_ndr   (200 steps): rpcrt4.dll (UuidCreate, UuidCreateNil, UuidIsNil, UuidEqual,
 *                                  UuidCompare, UuidHash, UuidToStringW/UuidFromStringW,
 *                                  RpcStringBindingComposeW/ParseW, RpcBindingFromStringBindingW,
 *                                  RpcBindingToStringBindingW, RpcBindingFree, RpcStringFreeW,
 *                                  MesEncodeDynBufferHandleCreate, MesEncodeFixedBufferHandleCreate,
 *                                  MesDecodeBufferHandleCreate, MesBufferHandleReset, MesHandleFree)
 *   2. fuzz.netapi    (200 steps): netapi32.dll (NetApiBufferAllocate/Reallocate/Size/Free,
 *                                  NetWkstaGetInfo, NetServerGetInfo) + mpr.dll (WNetGetConnectionW,
 *                                  WNetOpenEnumW/WNetCloseEnum, WNetGetUniversalNameW,
 *                                  WNetGetLastErrorW)
 *   3. fuzz.actctx    (200 steps): kernel32 activation contexts from temp manifests (CreateActCtxW,
 *                                  AddRefActCtx/ReleaseActCtx, ActivateActCtx/DeactivateActCtx incl.
 *                                  forced early deactivation, GetCurrentActCtx, QueryActCtxW,
 *                                  FindActCtxSectionStringW) + version.dll (GetFileVersionInfoSizeW,
 *                                  GetFileVersionInfoW, VerQueryValueW)
 *   4. fuzz.psapi_th  (200 steps): psapi.dll (GetProcessMemoryInfo, GetModuleInformation,
 *                                  GetModuleBaseNameW, GetModuleFileNameExW, EnumProcessModulesEx) +
 *                                  Toolhelp (process/module/thread/heap-list snapshots) + ntdll
 *                                  NtQuerySystemInformation(SystemProcessIdInformation = 88)
 *   5. fuzz.dpapi_idn (200 steps): crypt32.dll (CryptProtectData/CryptUnprotectData,
 *                                  CryptProtectMemory/CryptUnprotectMemory) + normaliz.dll
 *                                  (NormalizeString, IsNormalizedString, IdnToAscii, IdnToUnicode) +
 *                                  kernel32 console (CreateConsoleScreenBuffer,
 *                                  GetConsoleScreenBufferInfo)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress).
 * All rng_u32() calls explicitly sequenced. Each domain seeds g_rng independently. A missing DLL
 * or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic
 * fields are logged: status codes, GLE, invariants and content hashes (random UUIDs, DPAPI
 * blobs, module/process counts, paths and host names are reduced to invariants).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x544954414E494156ULL;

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

/* Per-step guard: an exception the API leaves unhandled (AV, SXS early deactivation, ...) becomes an
 * "exc:<code>" row instead of ending the pack, so every run still logs all 1,000 rows. Only
 * error-severity system codes are caught (not debug/C++/RPC codes). MSVC (the Windows CI build) uses
 * SEH, so it sees only exceptions the API did not handle itself; MinGW uses a first-chance VEH +
 * longjmp. The inner one-pass loop keeps `continue` in step bodies working. */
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
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c)) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

static uint32_t fnv(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    uint32_t h = 2166136261u;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}

static uint32_t wfnv(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

static const WCHAR *wbase(const WCHAR *p)
{
    const WCHAR *b = p;
    for (; *p; p++) if (*p == L'\\' || *p == L'/') b = p + 1;
    return b;
}

/* Case-insensitive ASCII compare of two wide strings (module names/paths). */
static int wieq(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = *a, y = *b;
        if (x >= L'A' && x <= L'Z') x = (WCHAR)(x + 32);
        if (y >= L'A' && y <= L'Z') y = (WCHAR)(y + 32);
        if (x != y) return 0;
        if (!x) return 1;
    }
}

#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0xDEAD0u)

/* =========================================================================
 * DOMAIN 1: RPC UUIDs, string bindings and MES handles (rpcrt4.dll) (200 steps)
 * ========================================================================= */
static void fuzz_rpc_ndr(void)
{
    g_rng = 0x5250434E44523536ULL;
    HMODULE r = LoadLibraryA("rpcrt4.dll");
    typedef long (WINAPI *PFN_UCr)(GUID *);
    typedef int  (WINAPI *PFN_UIsNil)(GUID *, long *);
    typedef int  (WINAPI *PFN_UCmp)(GUID *, GUID *, long *);
    typedef unsigned short (WINAPI *PFN_UHash)(GUID *, long *);
    typedef long (WINAPI *PFN_UToS)(const GUID *, WCHAR **);
    typedef long (WINAPI *PFN_UFromS)(WCHAR *, GUID *);
    typedef long (WINAPI *PFN_Compose)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **);
    typedef long (WINAPI *PFN_Parse)(WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **);
    typedef long (WINAPI *PFN_FromSB)(WCHAR *, void **);
    typedef long (WINAPI *PFN_BFree)(void **);
    typedef long (WINAPI *PFN_ToSB)(void *, WCHAR **);
    typedef long (WINAPI *PFN_SFree)(WCHAR **);
    typedef long (WINAPI *PFN_MesDyn)(char **, unsigned long *, void **);
    typedef long (WINAPI *PFN_MesFix)(char *, unsigned long, unsigned long *, void **);
    typedef long (WINAPI *PFN_MesDec)(char *, unsigned long, void **);
    typedef long (WINAPI *PFN_MesReset)(void *, unsigned long, int, char **, unsigned long, unsigned long *);
    typedef long (WINAPI *PFN_MesFree)(void *);
    PFN_UCr    pCreate  = (PFN_UCr)gp(r, "UuidCreate");
    PFN_UCr    pNil     = (PFN_UCr)gp(r, "UuidCreateNil");
    PFN_UIsNil pIsNil   = (PFN_UIsNil)gp(r, "UuidIsNil");
    PFN_UCmp   pEqual   = (PFN_UCmp)gp(r, "UuidEqual");
    PFN_UCmp   pCompare = (PFN_UCmp)gp(r, "UuidCompare");
    PFN_UHash  pHash    = (PFN_UHash)gp(r, "UuidHash");
    PFN_UToS   pToS     = (PFN_UToS)gp(r, "UuidToStringW");
    PFN_UFromS pFromS   = (PFN_UFromS)gp(r, "UuidFromStringW");
    PFN_Compose pCompose = (PFN_Compose)gp(r, "RpcStringBindingComposeW");
    PFN_Parse  pParse   = (PFN_Parse)gp(r, "RpcStringBindingParseW");
    PFN_FromSB pFromSB  = (PFN_FromSB)gp(r, "RpcBindingFromStringBindingW");
    PFN_BFree  pBFree   = (PFN_BFree)gp(r, "RpcBindingFree");
    PFN_ToSB   pToSB    = (PFN_ToSB)gp(r, "RpcBindingToStringBindingW");
    PFN_SFree  pSFree   = (PFN_SFree)gp(r, "RpcStringFreeW");
    PFN_MesDyn pMesDyn  = (PFN_MesDyn)gp(r, "MesEncodeDynBufferHandleCreate");
    PFN_MesFix pMesFix  = (PFN_MesFix)gp(r, "MesEncodeFixedBufferHandleCreate");
    PFN_MesDec pMesDec  = (PFN_MesDec)gp(r, "MesDecodeBufferHandleCreate");
    PFN_MesReset pMesReset = (PFN_MesReset)gp(r, "MesBufferHandleReset");
    PFN_MesFree pMesFree = (PFN_MesFree)gp(r, "MesHandleFree");
    int ok = pCreate && pNil && pIsNil && pEqual && pCompare && pHash && pToS && pFromS && pCompose &&
             pParse && pFromSB && pBFree && pToSB && pSFree;
    int mes_ok = pMesDyn && pMesFix && pMesDec && pMesReset && pMesFree;

    /* Pool holds only deterministic UUIDs (rng bytes, nil, parsed); UuidCreate output is never stored. */
    GUID u[4];
    memset(u, 0, sizeof(u));
    void *bind[2] = { NULL, NULL };
    static WCHAR kPs0[] = L"ncalrpc", kPs1[] = L"ncacn_np", kPs2[] = L"ncacn_bogus";
    static WCHAR kEp0[] = L"sw56ep", kEp2[] = L"\\pipe\\sw56";
    static WCHAR kOpt[] = L"Security=Impersonation Static True";
    static WCHAR *const kPs[3] = { kPs0, kPs1, kPs2 };
    static WCHAR *const kEp[3] = { kEp0, NULL, kEp2 };
    static WCHAR kBad0[] = L"garbage", kBad1[] = L"ncacn_bogus:[x]", kBad2[] = L"ncalrpc:[sw56ep]", kBad3[] = L"";
    static WCHAR *const kBadSB[4] = { kBad0, kBad1, kBad2, kBad3 };
    static WCHAR kU0[] = L"", kU1[] = L"not-a-uuid", kU2[] = L"{12345678-1234-1234-1234-123456789abc}",
                 kU3[] = L"12345678-1234-1234-1234-123456789ABC", kU4[] = L"12345678-1234-1234-1234-123456789abcd",
                 kU5[] = L"00000000-0000-0000-0000-000000000000";
    static WCHAR *const kUs[7] = { kU0, kU1, kU2, kU3, kU4, kU5, NULL };
    static union { uint64_t align; char b[512]; } mesu;  /* MES buffers must be 8-byte aligned */
    char *mesbuf = mesu.b;

    for (int step = 0; step < 200; step++) {
        char k[40], val[192];
        snprintf(k, sizeof(k), "fuzz.rpc_ndr.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(13);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(5);
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        long st = -1;

        if (op == 0) {
            for (int i = 0; i < 4; i++) { uint32_t w = rng_u32(0xFFFFFFFFu); memcpy((BYTE *)&u[a] + i * 4, &w, 4); }
            unsigned short h = pHash(&u[a], &st);
            snprintf(val, sizeof(val), "gen:%u:%08X:%04X:%ld", a, (unsigned)fnv(&u[a], 16), h, st);
            emit(k, val, "0", "-");
        } else if (op == 1) {
            GUID t;
            long s = pCreate(&t);
            snprintf(val, sizeof(val), "create:%ld:%u:%u:%d", s, (unsigned)(t.Data3 >> 12), (unsigned)(t.Data4[0] >> 6),
                     pIsNil(&t, &st));
            emit(k, val, "0", "-");
        } else if (op == 2) {
            long s = pNil(&u[a]);
            int n1 = pIsNil(&u[a], &st);
            long st2 = -1;
            int n2 = pIsNil(NULL, &st2);
            snprintf(val, sizeof(val), "nil:%u:%ld:%d:%ld:%d:%ld", a, s, n1, st, n2, st2);
            emit(k, val, "0", "-");
        } else if (op == 3) {
            int n = pIsNil(&u[a], &st);
            snprintf(val, sizeof(val), "isnil:%u:%d:%ld", a, n, st);
            emit(k, val, "0", "-");
        } else if (op == 4) {
            /* index 4 = NULL (treated as the nil GUID) */
            GUID *pa = &u[a];
            GUID *pb = b < 4 ? &u[b] : NULL;
            long st2 = -1;
            int eq = pEqual(pa, pb, &st);
            int cmp = pCompare(pa, pb, &st2);
            snprintf(val, sizeof(val), "cmp:%u:%u:%d:%ld:%d:%ld", a, b, eq, st, cmp, st2);
            emit(k, val, "0", "-");
        } else if (op == 5) {
            unsigned short h = pHash(b < 4 ? &u[b] : NULL, &st);
            snprintf(val, sizeof(val), "hash:%u:%04X:%ld", b, h, st);
            emit(k, val, "0", "-");
        } else if (op == 6) {
            WCHAR *s = NULL;
            long s1 = pToS(&u[a], &s);
            uint32_t h = wfnv(s);
            GUID back;
            memset(&back, 0, sizeof(back));
            long s2 = s ? pFromS(s, &back) : -1;
            int rt = !memcmp(&back, &u[a], sizeof(GUID));
            long s3 = pSFree(&s);
            snprintf(val, sizeof(val), "tostr:%u:%ld:%08X:%ld:%d:%ld:%d", a, s1, (unsigned)h, s2, rt, s3, s == NULL);
            emit(k, val, "0", "-");
        } else if (op == 7) {
            uint32_t si = rng_u32(7);
            GUID t;
            memset(&t, 0xAB, sizeof(t));
            long s = pFromS(kUs[si], &t);
            if (s == 0) u[a] = t;
            snprintf(val, sizeof(val), "fromstr:%u:%u:%ld:%08X", si, a, s, (unsigned)fnv(&t, 16));
            emit(k, val, "0", "-");
        } else if (op == 8) {
            uint32_t pi = rng_u32(3);
            uint32_t ei = rng_u32(3);
            uint32_t oi = rng_u32(2);
            uint32_t ui = rng_u32(2);
            WCHAR *us = NULL, *sb = NULL;
            if (ui) pToS(&u[a], &us);
            long s1 = pCompose(us, kPs[pi], NULL, kEp[ei], oi ? kOpt : NULL, &sb);
            uint32_t h = wfnv(sb);
            WCHAR *po = NULL, *pp = NULL, *pn = NULL, *pe = NULL, *pz = NULL;
            long s2 = sb ? pParse(sb, &po, &pp, &pn, &pe, &pz) : -1;
            uint32_t hc = wfnv(po) ^ (wfnv(pp) * 3u) ^ (wfnv(pn) * 5u) ^ (wfnv(pe) * 7u) ^ (wfnv(pz) * 11u);
            pSFree(&po); pSFree(&pp); pSFree(&pn); pSFree(&pe); pSFree(&pz);
            pSFree(&sb);
            pSFree(&us);
            snprintf(val, sizeof(val), "compose:%u:%u:%u:%u:%ld:%08X:%ld:%08X", pi, ei, oi, ui, s1, (unsigned)h, s2, (unsigned)hc);
            emit(k, val, "0", "-");
        } else if (op == 9) {
            uint32_t slot = a & 1;
            uint32_t bad = rng_u32(3);
            WCHAR *sb = NULL;
            long s0 = 0;
            if (bind[slot]) pBFree(&bind[slot]);
            if (bad == 0) s0 = pCompose(NULL, kPs[b % 2], NULL, kEp[0], NULL, &sb);
            long s1 = pFromSB(bad == 0 ? sb : kBadSB[b % 4], &bind[slot]);
            pSFree(&sb);
            snprintf(val, sizeof(val), "fromsb:%u:%u:%u:%ld:%ld:%d", slot, bad, b, s0, s1, bind[slot] != NULL);
            emit(k, val, "0", "-");
        } else if (op == 10) {
            /* Host names are machine-specific: hash every component except the network address. */
            uint32_t slot = a & 1;
            WCHAR *sb = NULL;
            long s1 = pToSB(bind[slot], &sb);
            WCHAR *po = NULL, *pp = NULL, *pn = NULL, *pe = NULL, *pz = NULL;
            long s2 = sb ? pParse(sb, &po, &pp, &pn, &pe, &pz) : -1;
            uint32_t hc = wfnv(po) ^ (wfnv(pp) * 3u) ^ (wfnv(pe) * 7u) ^ (wfnv(pz) * 11u);
            int netempty = !pn || !pn[0];
            pSFree(&po); pSFree(&pp); pSFree(&pn); pSFree(&pe); pSFree(&pz);
            pSFree(&sb);
            snprintf(val, sizeof(val), "tosb:%u:%d:%ld:%ld:%08X:%d", slot, bind[slot] != NULL, s1, s2, (unsigned)hc, netempty);
            emit(k, val, "0", "-");
        } else if (op == 11) {
            uint32_t slot = a & 1;
            int had = bind[slot] != NULL;
            long s1 = pBFree(&bind[slot]);
            snprintf(val, sizeof(val), "bfree:%u:%d:%ld:%d", slot, had, s1, bind[slot] == NULL);
            emit(k, val, "0", "-");
        } else {
            if (!mes_ok) { emit(k, "noapi", "0", "-"); continue; }
            void *h = NULL;
            long s1, s2 = -1, s3 = -1;
            if (a == 0) {
                char *buf = NULL;
                unsigned long sz = 0;
                s1 = pMesDyn(&buf, &sz, &h);
                /* 2 = MES_DYNAMIC_BUFFER_HANDLE, 0 = MES_ENCODE; b == 4 tries an invalid handle style */
                if (h) s2 = pMesReset(h, b == 4 ? 99u : 2u, 0, &buf, 0, &sz);
            } else if (a == 1) {
                unsigned long enc = 0;
                /* odd b = misaligned buffer (MES buffers must be 8-byte aligned) */
                s1 = pMesFix(mesbuf + (b & 1), (unsigned long)(sizeof(mesu.b) - 8), &enc, &h);
                if (h) { char *fb = mesbuf; s2 = pMesReset(h, 1u /* MES_FIXED_BUFFER_HANDLE */, 0, &fb, 64, &enc); }
            } else if (a == 2) {
                s1 = pMesDec(mesbuf + (b & 1), (unsigned long)(b < 2 ? 64 : 7), &h);
            } else {
                /* fixed-buffer reset of a dynamic handle with a misaligned buffer */
                char *buf = NULL;
                unsigned long sz = 0;
                s1 = pMesDyn(&buf, &sz, &h);
                if (h) { char *fb = mesbuf + 1 + (b & 1); s2 = pMesReset(h, 1u, 0, &fb, 64, &sz); }
            }
            if (h) s3 = pMesFree(h);
            snprintf(val, sizeof(val), "mes:%u:%u:%ld:%ld:%ld", a, b, s1, s2, s3);
            emit(k, val, "0", "-");
        }
        STEP_END(k)
    }
    if (pBFree) for (int i = 0; i < 2; i++) if (bind[i]) pBFree(&bind[i]);
}

/* =========================================================================
 * DOMAIN 2: NetAPI buffers/info + MPR (netapi32.dll, mpr.dll) (200 steps)
 * ========================================================================= */
typedef struct { DWORD platform; LPWSTR name; LPWSTR group; DWORD major; DWORD minor; } SW_WKSTA_100;
typedef struct { DWORD platform; LPWSTR name; DWORD major; DWORD minor; DWORD type; LPWSTR comment; } SW_SERVER_101;
typedef struct { DWORD dwScope, dwType, dwDisplayType, dwUsage; LPWSTR lpLocalName, lpRemoteName, lpComment, lpProvider; } SW_NETRES;

static void fuzz_netapi(void)
{
    g_rng = 0x4E45544150493536ULL;
    HMODULE n = LoadLibraryA("netapi32.dll");
    HMODULE m = LoadLibraryA("mpr.dll");
    typedef DWORD (WINAPI *PFN_Alloc)(DWORD, void **);
    typedef DWORD (WINAPI *PFN_Realloc)(void *, DWORD, void **);
    typedef DWORD (WINAPI *PFN_Size)(void *, DWORD *);
    typedef DWORD (WINAPI *PFN_Free)(void *);
    typedef DWORD (WINAPI *PFN_Info)(LPWSTR, DWORD, BYTE **);
    typedef DWORD (WINAPI *PFN_GetConn)(LPCWSTR, LPWSTR, DWORD *);
    typedef DWORD (WINAPI *PFN_OpenEnum)(DWORD, DWORD, DWORD, SW_NETRES *, HANDLE *);
    typedef DWORD (WINAPI *PFN_CloseEnum)(HANDLE);
    typedef DWORD (WINAPI *PFN_Univ)(LPCWSTR, DWORD, void *, DWORD *);
    typedef DWORD (WINAPI *PFN_LastErr)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD);
    PFN_Alloc   pAlloc   = (PFN_Alloc)gp(n, "NetApiBufferAllocate");
    PFN_Realloc pRealloc = (PFN_Realloc)gp(n, "NetApiBufferReallocate");
    PFN_Size    pSize    = (PFN_Size)gp(n, "NetApiBufferSize");
    PFN_Free    pFree    = (PFN_Free)gp(n, "NetApiBufferFree");
    PFN_Info    pWksta   = (PFN_Info)gp(n, "NetWkstaGetInfo");
    PFN_Info    pServer  = (PFN_Info)gp(n, "NetServerGetInfo");
    PFN_GetConn pGetConn = (PFN_GetConn)gp(m, "WNetGetConnectionW");
    PFN_OpenEnum pOpenEnum = (PFN_OpenEnum)gp(m, "WNetOpenEnumW");
    PFN_CloseEnum pCloseEnum = (PFN_CloseEnum)gp(m, "WNetCloseEnum");
    PFN_Univ    pUniv    = (PFN_Univ)gp(m, "WNetGetUniversalNameW");
    PFN_LastErr pLastErr = (PFN_LastErr)gp(m, "WNetGetLastErrorW");
    int buf_ok = pAlloc && pRealloc && pSize && pFree;

    void *nb[3] = { NULL, NULL, NULL };
    DWORD nlen[3] = { 0, 0, 0 };
    BYTE nseed[3] = { 0, 0, 0 };
    static const DWORD kSz[4] = { 0, 1, 100, 4096 };

    for (int step = 0; step < 200; step++) {
        char k[40], val[160];
        snprintf(k, sizeof(k), "fuzz.netapi.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(4);
        uint32_t slot = rng_u32(3);
        uint32_t v = rng_u32(4); /* drawn every step: a missing export must not shift the stream */
        uint32_t v3 = rng_u32(3);

        if (op == 0 && buf_ok) {
            if (nb[slot]) pFree(nb[slot]);
            nb[slot] = NULL;
            DWORD st = pAlloc(kSz[a], &nb[slot]);
            DWORD sz = 0, s2 = nb[slot] ? pSize(nb[slot], &sz) : (DWORD)-1;
            nlen[slot] = nb[slot] ? kSz[a] : 0;
            nseed[slot] = (BYTE)(step * 7);
            for (DWORD i = 0; i < nlen[slot]; i++) ((BYTE *)nb[slot])[i] = (BYTE)(nseed[slot] + i);
            snprintf(val, sizeof(val), "alloc:%u:%lu:%lu:%d:%lu:%lu", slot, (unsigned long)kSz[a], (unsigned long)st,
                     nb[slot] != NULL, (unsigned long)s2, (unsigned long)sz);
            emit(k, val, "0", "-");
        } else if (op == 1 && buf_ok) {
            void *p = NULL;
            DWORD st = pRealloc(nb[slot], kSz[a], &p);
            int pre = -1;
            if (st == 0 && p) {
                DWORD keep = nlen[slot] < kSz[a] ? nlen[slot] : kSz[a];
                pre = 1;
                for (DWORD i = 0; i < keep; i++) if (((BYTE *)p)[i] != (BYTE)(nseed[slot] + i)) { pre = 0; break; }
                nb[slot] = p;
                nlen[slot] = keep;
            } else if (st == 0 && !p) {
                nb[slot] = NULL;
                nlen[slot] = 0;
            }
            snprintf(val, sizeof(val), "realloc:%u:%lu:%lu:%d:%d", slot, (unsigned long)kSz[a], (unsigned long)st, p != NULL, pre);
            emit(k, val, "0", "-");
        } else if (op == 2 && buf_ok) {
            DWORD sz = 0xFFFFFFFFu;
            DWORD st = pSize(nb[slot], &sz);
            snprintf(val, sizeof(val), "size:%u:%d:%lu:%lu", slot, nb[slot] != NULL, (unsigned long)st,
                     (unsigned long)(st == 0 ? sz : 0));
            emit(k, val, "0", "-");
        } else if (op == 3 && buf_ok) {
            DWORD st = pFree(nb[slot]);
            snprintf(val, sizeof(val), "free:%u:%d:%lu", slot, nb[slot] != NULL, (unsigned long)st);
            nb[slot] = NULL;
            nlen[slot] = 0;
            emit(k, val, "0", "-");
        } else if (op == 4 && pWksta && pFree) {
            static const DWORD kLv[4] = { 100, 101, 102, 99 };
            BYTE *p = NULL;
            DWORD st = pWksta(NULL, kLv[a], &p);
            SW_WKSTA_100 w;
            memset(&w, 0, sizeof(w));
            if (st == 0 && p) memcpy(&w, p, sizeof(w));
            if (p) pFree(p);
            snprintf(val, sizeof(val), "wksta:%lu:%lu:%lu:%lu:%lu:%d:%d", (unsigned long)kLv[a], (unsigned long)st,
                     (unsigned long)w.platform, (unsigned long)w.major, (unsigned long)w.minor,
                     w.name && w.name[0], w.group != NULL);
            emit(k, val, "0", "-");
        } else if (op == 5 && pServer && pFree) {
            static const DWORD kLv[4] = { 100, 101, 99, 100 };
            BYTE *p = NULL;
            DWORD st = pServer(NULL, kLv[a], &p);
            SW_SERVER_101 s;
            memset(&s, 0, sizeof(s));
            if (st == 0 && p) { if (kLv[a] == 101) memcpy(&s, p, sizeof(s)); else memcpy(&s.platform, p, sizeof(DWORD)); }
            if (p) pFree(p);
            snprintf(val, sizeof(val), "server:%lu:%lu:%lu:%lu:%lu", (unsigned long)kLv[a], (unsigned long)st,
                     (unsigned long)s.platform, (unsigned long)(kLv[a] == 101 ? s.major : 0),
                     (unsigned long)(kLv[a] == 101 ? s.minor : 0));
            emit(k, val, "0", "-");
        } else if (op == 6 && pGetConn) {
            /* "Q:" is assumed unmapped; "QQ" is not a device name. */
            static const WCHAR *const kDev[4] = { L"C:", L"Q:", L"QQ", L"" };
            WCHAR buf[64];
            DWORD len = v == 1 ? 0 : 64;
            DWORD st;
            if (v == 2) st = pGetConn(NULL, buf, &len);
            else if (v == 3) st = pGetConn(kDev[a], buf, NULL);
            else st = pGetConn(kDev[a], buf, &len);
            snprintf(val, sizeof(val), "getconn:%u:%u:%lu", a, v, (unsigned long)st);
            emit(k, val, "0", "-");
        } else if (op == 7 && pOpenEnum && pCloseEnum) {
            /* RESOURCE_CONNECTED/REMEMBERED only: GLOBALNET would browse the network. */
            static const DWORD kScope[4] = { 1, 3, 0x99, 1 };
            uint32_t v = v3;
            HANDLE h = NULL;
            DWORD st;
            if (v == 0) st = pOpenEnum(kScope[a], 0, 0, NULL, &h);
            else if (v == 1) st = pOpenEnum(kScope[a], 0x99, 0, NULL, &h);
            else st = pOpenEnum(kScope[a], 0, 0, NULL, NULL);
            /* MPR enum handles are pointers on Windows: only NULL is a safe invalid handle. */
            DWORD sc = pCloseEnum((st == 0 && h) ? h : NULL);
            snprintf(val, sizeof(val), "openenum:%u:%u:%lu:%d:%lu", a, v, (unsigned long)st, st == 0 && h != NULL, (unsigned long)sc);
            emit(k, val, "0", "-");
        } else if (op == 8 && pUniv) {
            static const DWORD kLv[4] = { 1, 2, 99, 1 };
            static const WCHAR *const kPath[4] = { L"C:\\Windows", L"Q:\\x", L"", NULL };
            BYTE buf[512];
            DWORD len = a == 3 ? 4 : sizeof(buf);
            DWORD st = pUniv(kPath[v], kLv[a], buf, &len);
            snprintf(val, sizeof(val), "univ:%u:%u:%lu", a, v, (unsigned long)st);
            emit(k, val, "0", "-");
        } else if (op == 9 && pLastErr) {
            DWORD err = 0xFFFFFFFFu;
            WCHAR eb[128], pb[64];
            DWORD st = pLastErr(&err, eb, 128, pb, 64);
            snprintf(val, sizeof(val), "lasterr:%lu:%lu", (unsigned long)st, (unsigned long)err);
            emit(k, val, "0", "-");
        } else {
            emit(k, "noapi", "0", "-");
        }
        STEP_END(k)
    }
    if (pFree) for (int i = 0; i < 3; i++) if (nb[i]) pFree(nb[i]);
}

/* =========================================================================
 * DOMAIN 3: Activation contexts (kernel32) + version.dll (200 steps)
 * ========================================================================= */
static const char kManA[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"Titania.Sweep56.A\" version=\"1.2.3.4\"/>\r\n"
    "<file name=\"sw56a.dll\"><windowClass>Sw56ClassA</windowClass></file>\r\n"
    "</assembly>\r\n";
static const char kManB[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"Titania.Sweep56.B\" version=\"2.0.0.0\"/>\r\n"
    "<file name=\"sw56b.dll\"/>\r\n"
    "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>"
    "<supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application></compatibility>\r\n"
    "</assembly>\r\n";
static const char kManC[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"Titania.Sweep56.C\" ";
static const char kManD[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"Titania.Sweep56.D\" version=\"1.2.x.4\"/>\r\n"
    "</assembly>\r\n";

static int write_file(const WCHAR *path, const char *data, size_t n)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL r = WriteFile(h, data, (DWORD)n, &w, NULL);
    CloseHandle(h);
    return r && w == n;
}

typedef struct { HANDLE hActCtx; DWORD dwFlags; } SW_ACT_BASIC;
typedef struct { DWORD ulFlags; DWORD RunLevel; DWORD UiAccess; } SW_ACT_RUNLEVEL;

static void fuzz_actctx(void)
{
    g_rng = 0x41435443545A3536ULL;
    HMODULE v = LoadLibraryA("version.dll");
    typedef DWORD (WINAPI *PFN_VSize)(LPCWSTR, DWORD *);
    typedef BOOL  (WINAPI *PFN_VInfo)(LPCWSTR, DWORD, DWORD, void *);
    typedef BOOL  (WINAPI *PFN_VQuery)(const void *, LPCWSTR, void **, UINT *);
    PFN_VSize  pVSize  = (PFN_VSize)gp(v, "GetFileVersionInfoSizeW");
    PFN_VInfo  pVInfo  = (PFN_VInfo)gp(v, "GetFileVersionInfoW");
    PFN_VQuery pVQuery = (PFN_VQuery)gp(v, "VerQueryValueW");

    WCHAR tmp[MAX_PATH], path[5][MAX_PATH + 32];
    DWORD tl = GetTempPathW(MAX_PATH, tmp);
    if (!tl || tl >= MAX_PATH) wcscpy(tmp, L".\\");
    static const WCHAR *const kName[5] = { L"sw56_a.manifest", L"sw56_b.manifest", L"sw56_c.manifest",
                                           L"sw56_d.manifest", L"sw56_nonexistent_dir\\x.manifest" };
    for (int i = 0; i < 5; i++) { wcscpy(path[i], tmp); wcscat(path[i], kName[i]); }
    write_file(path[0], kManA, sizeof(kManA) - 1);
    write_file(path[1], kManB, sizeof(kManB) - 1);
    write_file(path[2], kManC, sizeof(kManC) - 1);
    write_file(path[3], kManD, sizeof(kManD) - 1);

    WCHAR self[MAX_PATH], k32[MAX_PATH];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) self[0] = 0;
    if (!GetModuleFileNameW(GetModuleHandleW(L"kernel32.dll"), k32, MAX_PATH)) k32[0] = 0;

    HANDLE ah[4] = { NULL, NULL, NULL, NULL };
    int aref[4] = { 0, 0, 0, 0 };
    ULONG_PTR cookie[16];
    HANDLE chnd[16];
    int depth = 0;
    static const WCHAR *const kKey[4] = { L"sw56a.dll", L"Sw56ClassA", L"sw56b.dll", L"kernel32.dll" };
    static const ULONG kSect[4] = { ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION,
                                    ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION,
                                    ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION,
                                    ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION };

    for (int step = 0; step < 200; step++) {
        char k[40], val[192];
        snprintf(k, sizeof(k), "fuzz.actctx.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(11);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(6);
        SetLastError(0);

        if (op == 0) {
            /* b: 0 A, 1 B, 2 truncated XML, 3 bad version, 4 missing file, 5 bad cbSize */
            while (aref[a] > 0) { ReleaseActCtx(ah[a]); aref[a]--; }
            ah[a] = NULL;
            ACTCTXW ac;
            memset(&ac, 0, sizeof(ac));
            ac.cbSize = b == 5 ? 4 : sizeof(ac);
            ac.lpSource = path[b == 5 ? 0 : b];
            HANDLE h = CreateActCtxW(&ac);
            DWORD e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            if (h != INVALID_HANDLE_VALUE) { ah[a] = h; aref[a] = 1; }
            snprintf(val, sizeof(val), "create:%u:%u:%d", a, b, h != INVALID_HANDLE_VALUE);
            emit_gle(k, val, e);
        } else if (op == 1) {
            AddRefActCtx(ah[a]);
            if (ah[a]) aref[a]++;
            snprintf(val, sizeof(val), "addref:%u:%d:%d", a, ah[a] != NULL, aref[a]);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            ReleaseActCtx(ah[a]);
            if (ah[a] && --aref[a] == 0) ah[a] = NULL;
            snprintf(val, sizeof(val), "release:%u:%d", a, aref[a]);
            emit(k, val, "0", "-");
        } else if (op == 3) {
            /* b == 4/5: activate the NULL context (valid: masks outer contexts) */
            HANDLE h = b >= 4 ? NULL : ah[a];
            if (depth >= 16) { emit(k, "act:full", "0", "-"); continue; }
            ULONG_PTR c = 0;
            BOOL r = ActivateActCtx(h, &c);
            DWORD e = r ? 0 : GetLastError();
            if (r) { cookie[depth] = c; chnd[depth] = h; depth++; }
            snprintf(val, sizeof(val), "act:%u:%d:%d:%d", a, h != NULL, (int)r, depth);
            emit_gle(k, val, e);
        } else if (op == 4) {
            if (!depth) { emit(k, "deact:empty", "0", "-"); continue; }
            BOOL r = DeactivateActCtx(0, cookie[depth - 1]);
            DWORD e = r ? 0 : GetLastError();
            if (r) depth--;
            snprintf(val, sizeof(val), "deact:%d:%d", (int)r, depth);
            emit_gle(k, val, e);
        } else if (op == 5) {
            /* Out-of-order: only with FORCE_EARLY_DEACTIVATION (flag 0 would raise an exception). */
            if (depth < 2) { emit(k, "early:shallow", "0", "-"); continue; }
            uint32_t idx = rng_u32((uint32_t)depth - 1);
            BOOL r = DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, cookie[idx]);
            DWORD e = r ? 0 : GetLastError();
            if (r) depth = (int)idx;
            snprintf(val, sizeof(val), "early:%u:%d:%d", idx, (int)r, depth);
            emit_gle(k, val, e);
        } else if (op == 6) {
            HANDLE h = INVALID_HANDLE_VALUE;
            BOOL r = GetCurrentActCtx(&h);
            HANDLE want = depth ? chnd[depth - 1] : NULL;
            int code = !r ? -1 : (h == NULL ? 0 : (h == want ? 1 : 2));
            if (r && h) ReleaseActCtx(h);
            snprintf(val, sizeof(val), "cur:%d:%d:%d", (int)r, code, depth ? (want != NULL) : -1);
            emit(k, val, "0", "-");
        } else if (op == 7) {
            if (!ah[a]) { emit(k, "query:empty", "0", "-"); continue; }
            SIZE_T len = 0;
            BYTE buf[256];
            memset(buf, 0, sizeof(buf));
            BOOL r;
            uint32_t vq = b % 5;
            if (vq == 0) r = QueryActCtxW(QUERY_ACTCTX_FLAG_NO_ADDREF, ah[a], NULL, ActivationContextBasicInformation, buf, sizeof(buf), &len);
            else if (vq == 1) r = QueryActCtxW(QUERY_ACTCTX_FLAG_NO_ADDREF, ah[a], NULL, ActivationContextBasicInformation, NULL, 0, &len);
            else if (vq == 2) r = QueryActCtxW(0, ah[a], NULL, 6 /* CompatibilityInformationInActivationContext */, buf, sizeof(buf), &len);
            else if (vq == 3) r = QueryActCtxW(0, ah[a], NULL, 5 /* RunlevelInformationInActivationContext */, buf, sizeof(buf), &len);
            else r = QueryActCtxW(0, ah[a], NULL, 99, buf, sizeof(buf), &len);
            DWORD e = r ? 0 : GetLastError();
            long f1 = -1, f2 = -1;
            if (r && vq == 0) { SW_ACT_BASIC bi; memcpy(&bi, buf, sizeof(bi)); f1 = bi.hActCtx == ah[a]; f2 = (long)bi.dwFlags; }
            if (r && vq == 2) { DWORD c; memcpy(&c, buf, 4); f1 = (long)c; }
            if (r && vq == 3) { SW_ACT_RUNLEVEL rl; memcpy(&rl, buf, sizeof(rl)); f1 = (long)rl.RunLevel; f2 = (long)rl.UiAccess; }
            snprintf(val, sizeof(val), "query:%u:%u:%d:%lu:%ld:%ld", a, vq, (int)r, (unsigned long)len, f1, f2);
            emit_gle(k, val, e);
        } else if (op == 8) {
            ACTCTX_SECTION_KEYED_DATA d;
            memset(&d, 0, sizeof(d));
            d.cbSize = b == 5 ? 4 : sizeof(d);
            BOOL r = FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, kSect[a], kKey[a], &d);
            DWORD e = r ? 0 : GetLastError();
            HANDLE want = depth ? chnd[depth - 1] : NULL;
            int code = !r ? -1 : (d.hActCtx == NULL ? 0 : (d.hActCtx == want ? 1 : 2));
            if (r && d.hActCtx) ReleaseActCtx(d.hActCtx);
            snprintf(val, sizeof(val), "find:%u:%d:%d:%lu:%lu:%d", a, b == 5, (int)r, r ? (unsigned long)d.ulDataFormatVersion : 0,
                     r ? (unsigned long)d.ulAssemblyRosterIndex : 0, code);
            emit_gle(k, val, e);
        } else {
            if (!pVSize || !pVInfo || !pVQuery) { emit(k, "noapi", "0", "-"); continue; }
            /* b: 0 self (no resource), 1 kernel32 size, 2 missing file, 3 fixed info, 4 translation,
             * 5 OriginalFilename / missing key / truncated buffer (by a) */
            static const WCHAR kMissing[] = L"C:\\sw56_no_such_dir\\nope.dll";
            const WCHAR *f = b == 0 ? self : (b == 2 ? kMissing : k32);
            DWORD hnd = 0xFFFFu;
            DWORD sz = pVSize(f, &hnd);
            DWORD e = sz ? 0 : GetLastError();
            if (b <= 2 || !sz || sz > (1u << 20)) {
                snprintf(val, sizeof(val), "vsize:%u:%d", b, sz > 0);
                emit_gle(k, val, e);
                continue;
            }
            BYTE *blk = (BYTE *)malloc(sz);
            if (!blk) { emit(k, "vinfo:oom", "0", "-"); continue; }
            if (b == 5 && a == 3) {
                /* Truncated block: log the copy result only (walking it would read past the copied bytes). */
                BOOL rt = pVInfo(f, 0, 16, blk);
                free(blk);
                snprintf(val, sizeof(val), "vtrunc:%d", (int)rt);
                emit(k, val, "0", "-");
                continue;
            }
            BOOL r = pVInfo(f, 0, sz, blk);
            void *q = NULL;
            UINT ql = 0;
            BOOL r2 = FALSE;
            if (b == 3) {
                r2 = r && pVQuery(blk, L"\\", &q, &ql);
                VS_FIXEDFILEINFO fi;
                memset(&fi, 0, sizeof(fi));
                if (r2 && q && ql >= sizeof(fi)) memcpy(&fi, q, sizeof(fi));
                snprintf(val, sizeof(val), "vfixed:%d:%d:%u:%lX:%lX:%lX:%lX", (int)r, (int)r2, ql, (unsigned long)fi.dwSignature,
                         (unsigned long)fi.dwStrucVersion, (unsigned long)fi.dwFileType, (unsigned long)fi.dwFileOS);
            } else if (b == 4) {
                r2 = r && pVQuery(blk, L"\\VarFileInfo\\Translation", &q, &ql);
                DWORD t = 0;
                if (r2 && q && ql >= 4) memcpy(&t, q, 4);
                snprintf(val, sizeof(val), "vtrans:%d:%d:%u:%08lX", (int)r, (int)r2, ql, (unsigned long)t);
            } else {
                const WCHAR *key = a == 1 ? L"\\StringFileInfo\\040904B0\\NoSuchKey" : L"\\StringFileInfo\\040904B0\\OriginalFilename";
                r2 = r && pVQuery(blk, key, &q, &ql);
                char s[40] = "-";
                if (r2 && q) {
                    const WCHAR *w = (const WCHAR *)q;
                    size_t i = 0;
                    for (; i < ql && w[i] && i < sizeof(s) - 1; i++) {
                        WCHAR ch = w[i];
                        s[i] = (char)((ch >= L'A' && ch <= L'Z') ? ch + 32 : (ch < 128 ? ch : '?'));
                    }
                    s[i] = 0;
                }
                snprintf(val, sizeof(val), "vstr:%u:%d:%d:%s", a, (int)r, (int)r2, s);
            }
            free(blk);
            emit(k, val, "0", "-");
        }
        STEP_END(k)
    }
    while (depth > 0) DeactivateActCtx(1 /* DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION */, cookie[--depth]);
    for (int i = 0; i < 4; i++) while (aref[i]-- > 0) ReleaseActCtx(ah[i]);
    for (int i = 0; i < 4; i++) DeleteFileW(path[i]);
}

/* =========================================================================
 * DOMAIN 4: PSAPI + Toolhelp + NtQuerySystemInformation(88) (200 steps)
 * ========================================================================= */
typedef struct {
    DWORD cb; DWORD PageFaultCount; SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage,
    QuotaPagedPoolUsage, QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage,
    PrivateUsage;
} SW_PMC_EX;
typedef struct { void *base; DWORD size; void *entry; } SW_MODINFO;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } SW_USTR;
typedef struct { HANDLE ProcessId; SW_USTR ImageName; } SW_SPII;

static void fuzz_psapi_th(void)
{
    g_rng = 0x50534150495448ULL;
    HMODULE ps = LoadLibraryA("psapi.dll");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef BOOL  (WINAPI *PFN_Pmc)(HANDLE, void *, DWORD);
    typedef BOOL  (WINAPI *PFN_ModInfo)(HANDLE, HMODULE, SW_MODINFO *, DWORD);
    typedef DWORD (WINAPI *PFN_ModName)(HANDLE, HMODULE, LPWSTR, DWORD);
    typedef BOOL  (WINAPI *PFN_EnumMods)(HANDLE, HMODULE *, DWORD, DWORD *, DWORD);
    typedef LONG  (WINAPI *PFN_NtQsi)(ULONG, void *, ULONG, ULONG *);
    PFN_Pmc      pPmc      = (PFN_Pmc)gp(ps, "GetProcessMemoryInfo");
    PFN_ModInfo  pModInfo  = (PFN_ModInfo)gp(ps, "GetModuleInformation");
    PFN_ModName  pBaseName = (PFN_ModName)gp(ps, "GetModuleBaseNameW");
    PFN_ModName  pFileEx   = (PFN_ModName)gp(ps, "GetModuleFileNameExW");
    PFN_EnumMods pEnumMods = (PFN_EnumMods)gp(ps, "EnumProcessModulesEx");
    PFN_NtQsi    pNtQsi    = (PFN_NtQsi)gp(nt, "NtQuerySystemInformation");

    HANDLE self = GetCurrentProcess();
    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    HMODULE mods[4] = { GetModuleHandleW(NULL), GetModuleHandleW(L"kernel32.dll"), nt, (HMODULE)(ULONG_PTR)0x10000u };
    WCHAR selfpath[MAX_PATH];
    if (!GetModuleFileNameW(NULL, selfpath, MAX_PATH)) selfpath[0] = 0;
    const WCHAR *selfbase = wbase(selfpath);

    for (int step = 0; step < 200; step++) {
        char k[40], val[192];
        snprintf(k, sizeof(k), "fuzz.psapi_th.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(4);
        SetLastError(0);

        if (op == 0 && pPmc) {
            SW_PMC_EX pm;
            memset(&pm, 0, sizeof(pm));
            DWORD cb = a == 0 ? (DWORD)offsetof(SW_PMC_EX, PrivateUsage) : (a == 1 ? (DWORD)sizeof(pm) : 4);
            BOOL r = pPmc(a == 3 ? BOGUS_HANDLE : self, &pm, a == 3 ? (DWORD)sizeof(pm) : cb);
            DWORD e = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "pmc:%u:%d:%lu:%d:%d:%d:%d", a, (int)r, (unsigned long)pm.cb, pm.WorkingSetSize > 0,
                     pm.PeakWorkingSetSize >= pm.WorkingSetSize, pm.PagefileUsage > 0, a == 1 ? pm.PrivateUsage > 0 : -1);
            emit_gle(k, val, e);
        } else if (op == 1 && pModInfo) {
            SW_MODINFO mi;
            memset(&mi, 0, sizeof(mi));
            BOOL r = pModInfo(self, mods[a], &mi, b == 3 ? (DWORD)sizeof(mi) - 1 : (DWORD)sizeof(mi));
            DWORD e = r ? 0 : GetLastError();
            int ent = !mi.entry ? 0 : (((BYTE *)mi.entry >= (BYTE *)mi.base && (BYTE *)mi.entry < (BYTE *)mi.base + mi.size) ? 1 : 2);
            snprintf(val, sizeof(val), "modinfo:%u:%d:%d:%d:%d:%d", a, b == 3, (int)r, mi.base == (void *)mods[a], mi.size > 0, ent);
            emit_gle(k, val, e);
        } else if (op == 2 && pBaseName) {
            WCHAR buf[MAX_PATH];
            memset(buf, 0, sizeof(buf));
            DWORD cch = b & 1 ? 4 : MAX_PATH;
            DWORD r = pBaseName(self, mods[a], buf, cch);
            DWORD e = r ? 0 : GetLastError();
            /* System module names are logged verbatim (case is part of the contract); the exe name is not. */
            char s[24] = "-";
            if (r && a == 0) snprintf(s, sizeof(s), "%d", cch == MAX_PATH ? wieq(buf, selfbase) : 9);
            else if (r) {
                size_t i = 0;
                for (; i < r && i < sizeof(s) - 1 && buf[i]; i++) s[i] = (char)(buf[i] < 128 ? buf[i] : '?');
                s[i] = 0;
            }
            snprintf(val, sizeof(val), "basename:%u:%lu:%lu:%s", a, (unsigned long)cch, (unsigned long)r, s);
            emit_gle(k, val, e);
        } else if (op == 3 && pFileEx) {
            WCHAR buf[MAX_PATH], ref[MAX_PATH];
            DWORD r = pFileEx(b == 3 ? BOGUS_HANDLE : self, mods[a], buf, MAX_PATH);
            DWORD e = r ? 0 : GetLastError();
            DWORD rr = GetModuleFileNameW(mods[a], ref, MAX_PATH);
            int same = (r && rr) ? wieq(buf, ref) : -1;
            snprintf(val, sizeof(val), "fileex:%u:%d:%d:%d", a, b == 3, r > 0, same);
            emit_gle(k, val, e);
        } else if (op == 4 && pEnumMods) {
            static const DWORD kFl[4] = { 0 /* DEFAULT */, 3 /* ALL */, 0x10 /* invalid */, 2 /* 64BIT */ };
            static HMODULE list[1024];
            DWORD need = 0;
            BOOL r1 = pEnumMods(self, NULL, 0, &need, kFl[a]);
            DWORD e1 = r1 ? 0 : GetLastError();
            DWORD need2 = 0;
            BOOL r2 = pEnumMods(self, list, sizeof(list), &need2, kFl[a]);
            int first = -1, k32 = -1;
            if (r2 && need2 >= sizeof(HMODULE)) {
                DWORD cnt = need2 / sizeof(HMODULE);
                if (cnt > 1024) cnt = 1024;
                first = list[0] == mods[0];
                k32 = 0;
                for (DWORD i = 0; i < cnt; i++) if (list[i] == mods[1]) { k32 = 1; break; }
            }
            snprintf(val, sizeof(val), "enummods:%u:%d:%d:%d:%d:%d:%d", a, (int)r1, need > 0, need % sizeof(HMODULE) == 0,
                     (int)r2, first, k32);
            emit_gle(k, val, e1);
        } else if (op == 5) {
            HANDLE s = CreateToolhelp32Snapshot(a == 3 ? 0 : TH32CS_SNAPPROCESS, 0);
            DWORD e = s == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            int r = -1, first0 = -1, found = 0, name = -1, parent = -1;
            if (s != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W pe;
                memset(&pe, 0, sizeof(pe));
                pe.dwSize = b == 3 ? 0 : sizeof(pe);
                r = Process32FirstW(s, &pe);
                if (!r) e = GetLastError();
                if (r) {
                    first0 = pe.th32ProcessID == 0;
                    for (int i = 0; i < 8192; i++) {
                        if (pe.th32ProcessID == pid) { found = 1; name = wieq(pe.szExeFile, selfbase); parent = pe.th32ParentProcessID != 0; break; }
                        if (!Process32NextW(s, &pe)) break;
                    }
                }
                CloseHandle(s);
            }
            snprintf(val, sizeof(val), "snapproc:%u:%d:%d:%d:%d:%d:%d", a == 3, b == 3, r, first0, found, name, parent);
            emit_gle(k, val, e);
        } else if (op == 6) {
            /* PID 0 = self; 4 = System; 0xFFFFFFF0 = no such process */
            DWORD pids[4] = { 0, pid, 4, 0xFFFFFFF0u };
            DWORD fl = TH32CS_SNAPMODULE | (b & 1 ? TH32CS_SNAPMODULE32 : 0);
            HANDLE s = CreateToolhelp32Snapshot(fl, pids[a]);
            /* A module load racing the snapshot fails it with ERROR_BAD_LENGTH; MSDN says retry. */
            for (int t = 0; t < 5 && s == INVALID_HANDLE_VALUE && GetLastError() == ERROR_BAD_LENGTH; t++)
                s = CreateToolhelp32Snapshot(fl, pids[a]);
            DWORD e = s == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            int r = -1, first = -1, k32 = -1;
            if (s != INVALID_HANDLE_VALUE) {
                MODULEENTRY32W me;
                memset(&me, 0, sizeof(me));
                me.dwSize = sizeof(me);
                r = Module32FirstW(s, &me);
                if (!r) e = GetLastError();
                if (r) {
                    first = me.hModule == mods[0];
                    k32 = 0;
                    for (int i = 0; i < 4096; i++) {
                        if (me.hModule == mods[1]) { k32 = 1; break; }
                        if (!Module32NextW(s, &me)) break;
                    }
                }
                CloseHandle(s);
            }
            snprintf(val, sizeof(val), "snapmod:%u:%u:%d:%d:%d:%d", a, b & 1, s != INVALID_HANDLE_VALUE, r, first, k32);
            emit_gle(k, val, e);
        } else if (op == 7) {
            HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            DWORD e = s == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            int r = -1, found = 0;
            if (s != INVALID_HANDLE_VALUE) {
                THREADENTRY32 te;
                memset(&te, 0, sizeof(te));
                te.dwSize = b == 3 ? 4 : sizeof(te);
                r = Thread32First(s, &te);
                if (!r) e = GetLastError();
                for (int i = 0; r && i < 65536; i++) {
                    if (te.th32ThreadID == tid) { found = te.th32OwnerProcessID == pid ? 1 : 2; break; }
                    if (!Thread32Next(s, &te)) break;
                }
                CloseHandle(s);
            }
            snprintf(val, sizeof(val), "snapthr:%d:%d:%d", b == 3, r, found);
            emit_gle(k, val, e);
        } else if (op == 8) {
            HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, a == 3 ? 0xFFFFFFF0u : 0);
            DWORD e = s == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            int r = -1, found = 0;
            if (s != INVALID_HANDLE_VALUE) {
                HEAPLIST32 hl;
                memset(&hl, 0, sizeof(hl));
                hl.dwSize = b == 3 ? 4 : sizeof(hl);
                r = Heap32ListFirst(s, &hl);
                if (!r) e = GetLastError();
                for (int i = 0; r && i < 4096; i++) {
                    if (hl.th32HeapID == (ULONG_PTR)GetProcessHeap()) { found = (hl.dwFlags & HF32_DEFAULT) ? 1 : 2; break; }
                    if (!Heap32ListNext(s, &hl)) break;
                }
                CloseHandle(s);
            }
            snprintf(val, sizeof(val), "snapheap:%u:%d:%d:%d", a == 3, b == 3, r, found);
            emit_gle(k, val, e);
        } else if (op == 9 && pNtQsi) {
            /* Image names are NT paths (machine-specific): log status and invariants only. */
            DWORD pids[4] = { pid, 0, 4, 0xFFFFFFF0u };
            WCHAR buf[512];
            SW_SPII info;
            memset(&info, 0, sizeof(info));
            info.ProcessId = (HANDLE)(ULONG_PTR)pids[a];
            info.ImageName.Buffer = buf;
            info.ImageName.MaximumLength = b == 2 ? 2 : (USHORT)sizeof(buf);
            ULONG ret = 0;
            LONG st = pNtQsi(88, &info, b == 3 ? (ULONG)sizeof(info) - 1 : (ULONG)sizeof(info), &ret);
            int tail = -1;
            if (st == 0 && a == 0 && info.ImageName.Length && info.ImageName.Length < sizeof(buf)) {
                buf[info.ImageName.Length / 2] = 0;
                tail = wieq(wbase(buf), selfbase);
            }
            snprintf(val, sizeof(val), "spii:%u:%u:%08lX:%d:%d:%d", a, b, (unsigned long)st, info.ImageName.Length > 0,
                     info.ImageName.MaximumLength > (b == 2 ? 2 : sizeof(buf)), tail);
            emit(k, val, "0", "-");
        } else {
            emit(k, "noapi", "0", "-");
        }
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 5: DPAPI + normalization/IDN + console screen buffers (200 steps)
 * ========================================================================= */
typedef struct { DWORD cbData; BYTE *pbData; } SW_BLOB;

static void fuzz_dpapi_idn(void)
{
    g_rng = 0x445041504944534EULL;
    HMODULE c = LoadLibraryA("crypt32.dll");
    HMODULE nz = LoadLibraryA("normaliz.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef BOOL (WINAPI *PFN_Prot)(SW_BLOB *, LPCWSTR, SW_BLOB *, void *, void *, DWORD, SW_BLOB *);
    typedef BOOL (WINAPI *PFN_Unprot)(SW_BLOB *, LPWSTR *, SW_BLOB *, void *, void *, DWORD, SW_BLOB *);
    typedef BOOL (WINAPI *PFN_Mem)(void *, DWORD, DWORD);
    typedef int  (WINAPI *PFN_Norm)(int, LPCWSTR, int, LPWSTR, int);
    typedef BOOL (WINAPI *PFN_IsNorm)(int, LPCWSTR, int);
    typedef int  (WINAPI *PFN_Idn)(DWORD, LPCWSTR, int, LPWSTR, int);
    PFN_Prot   pProt    = (PFN_Prot)gp(c, "CryptProtectData");
    PFN_Unprot pUnprot  = (PFN_Unprot)gp(c, "CryptUnprotectData");
    PFN_Mem    pPMem    = (PFN_Mem)gp(c, "CryptProtectMemory");
    PFN_Mem    pUMem    = (PFN_Mem)gp(c, "CryptUnprotectMemory");
    PFN_Norm   pNorm    = (PFN_Norm)gp(nz, "NormalizeString");
    PFN_IsNorm pIsNorm  = (PFN_IsNorm)gp(nz, "IsNormalizedString");
    PFN_Idn    pToAscii = (PFN_Idn)gp(nz, "IdnToAscii");
    PFN_Idn    pToUni   = (PFN_Idn)gp(nz, "IdnToUnicode");
    /* normaliz.dll forwards to kernel32 on current Windows; use kernel32 when it is absent. */
    if (!pNorm) pNorm = (PFN_Norm)gp(k32, "NormalizeString");
    if (!pIsNorm) pIsNorm = (PFN_IsNorm)gp(k32, "IsNormalizedString");
    if (!pToAscii) pToAscii = (PFN_Idn)gp(k32, "IdnToAscii");
    if (!pToUni) pToUni = (PFN_Idn)gp(k32, "IdnToUnicode");
    int dp_ok = pProt && pUnprot;

    /* DPAPI pool: protected blob (LocalAlloc'd by crypt32) + the plaintext/entropy it was made from. */
    SW_BLOB pb[3];
    BYTE plain[3][64];
    DWORD plen[3] = { 0, 0, 0 };
    uint32_t pent[3] = { 0, 0, 0 }, pdesc[3] = { 0, 0, 0 };
    memset(pb, 0, sizeof(pb));
    static BYTE kEnt1[] = "sw56-entropy-one";
    static BYTE kEnt2[] = { 0, 1, 2, 3, 4, 5, 6, 7 };
    SW_BLOB ents[3] = { { 0, NULL }, { sizeof(kEnt1) - 1, kEnt1 }, { sizeof(kEnt2), kEnt2 } };
    static const WCHAR *const kDesc[3] = { NULL, L"Sw56 secret", L"" };

    static const WCHAR s0[] = { 0x0065, 0x0301, 0 }, s1[] = { 0x00E9, 0 }, s2[] = { 0xFB01, 0 },
                       s3[] = { 0x212B, 0 }, s4[] = { 0x1E9B, 0x0323, 0 }, s5[] = { 0xAC00, 0 },
                       s6[] = { 0x1100, 0x1161, 0x11A8, 0 }, s7[] = { 'a', 'b', 'c', 0 }, s8[] = { 0xD800, 'a', 0 };
    static const WCHAR *const kNs[9] = { s0, s1, s2, s3, s4, s5, s6, s7, s8 };
    static const int kForm[5] = { 1, 2, 5, 6, 0x99 };
    static const WCHAR i0[] = { 'b', 0x00FC, 'c', 'h', 'e', 'r', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 },
                       i3[] = { 0x2665, '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    WCHAR ilong[80];
    for (int i = 0; i < 64; i++) ilong[i] = L'a';
    wcscpy(ilong + 64, L".example");
    const WCHAR *kIdn[7] = { i0, L"xn--bcher-kva.example", L"example.com", i3, ilong, L"a..b", L"Bad_Name.example" };
    static const DWORD kIf[4] = { 0, 1 /* ALLOW_UNASSIGNED */, 2 /* USE_STD3_ASCII_RULES */, 0x100 /* invalid */ };

    for (int step = 0; step < 200; step++) {
        char k[40], val[192];
        snprintf(k, sizeof(k), "fuzz.dpapi_idn.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(12);
        uint32_t a = rng_u32(3);
        uint32_t b = rng_u32(5);
        uint32_t cc = rng_u32(9);
        SetLastError(0);

        if (op == 0) {
            /* Draw before the export check: a missing export must not shift the stream. */
            uint32_t len = rng_u32(64) + 1;
            for (uint32_t i = 0; i < len; i++) { uint32_t x = rng_u32(256); plain[a][i] = (BYTE)x; }
            if (!dp_ok) { emit(k, "noapi", "0", "-"); continue; }
            if (pb[a].pbData) LocalFree(pb[a].pbData);
            memset(&pb[a], 0, sizeof(pb[a]));
            plen[a] = len;
            pent[a] = b % 3;
            pdesc[a] = cc % 3;
            SW_BLOB in = { len, plain[a] };
            DWORD fl = 1 /* UI_FORBIDDEN */ | (b == 4 ? 4u /* LOCAL_MACHINE */ : 0u);
            BOOL r = pProt(&in, kDesc[pdesc[a]], pent[a] ? &ents[pent[a]] : NULL, NULL, NULL, fl, &pb[a]);
            DWORD e = r ? 0 : GetLastError();
            if (!r) memset(&pb[a], 0, sizeof(pb[a]));
            snprintf(val, sizeof(val), "prot:%u:%u:%u:%u:%d:%d", a, len, pent[a], pdesc[a], (int)r, pb[a].cbData > len);
            emit_gle(k, val, e);
        } else if ((op == 1 || op == 2) && dp_ok) {
            /* op 1: correct entropy; op 2: wrong entropy (must fail) */
            if (!pb[a].pbData) { emit(k, "unprot:empty", "0", "-"); continue; }
            uint32_t ent = op == 1 ? pent[a] : (pent[a] + 1 + (b & 1)) % 3;
            SW_BLOB out = { 0, NULL };
            LPWSTR desc = NULL;
            BOOL r = pUnprot(&pb[a], &desc, ent ? &ents[ent] : NULL, NULL, NULL, 1, &out);
            DWORD e = r ? 0 : GetLastError();
            int same = r ? (out.cbData == plen[a] && !memcmp(out.pbData, plain[a], plen[a])) : -1;
            int dsame = r ? (desc && kDesc[pdesc[a]] ? !wcscmp(desc, kDesc[pdesc[a]]) : (desc ? (desc[0] == 0 ? 3 : 2) : 0)) : -1;
            if (out.pbData) LocalFree(out.pbData);
            if (desc) LocalFree(desc);
            snprintf(val, sizeof(val), "unprot:%u:%u:%u:%d:%d:%d", op, a, ent, (int)r, same, dsame);
            emit_gle(k, val, e);
        } else if (op == 3 && dp_ok) {
            /* Flip a byte in the trailing signature region of the blob. */
            if (!pb[a].pbData || pb[a].cbData < 8) { emit(k, "corrupt:empty", "0", "-"); continue; }
            BYTE *copy = (BYTE *)malloc(pb[a].cbData);
            if (!copy) { emit(k, "corrupt:oom", "0", "-"); continue; }
            memcpy(copy, pb[a].pbData, pb[a].cbData);
            copy[pb[a].cbData - 1 - b] ^= 0x5A;
            SW_BLOB in = { pb[a].cbData, copy };
            SW_BLOB out = { 0, NULL };
            BOOL r = pUnprot(&in, NULL, pent[a] ? &ents[pent[a]] : NULL, NULL, NULL, 1, &out);
            DWORD e = r ? 0 : GetLastError();
            if (out.pbData) LocalFree(out.pbData);
            free(copy);
            snprintf(val, sizeof(val), "corrupt:%u:%u:%d", a, b, (int)r);
            emit_gle(k, val, e);
        } else if (op == 4 && dp_ok) {
            BYTE junk[16];
            for (int i = 0; i < 16; i++) junk[i] = (BYTE)(i * 17 + b);
            SW_BLOB in = { sizeof(junk), junk };
            SW_BLOB out = { 0, NULL };
            BOOL r;
            if (b == 0) r = pProt(NULL, NULL, NULL, NULL, NULL, 1, &out);
            else if (b == 1) r = pProt(&in, NULL, NULL, NULL, NULL, 1, NULL);
            else if (b == 2) r = pUnprot(NULL, NULL, NULL, NULL, NULL, 1, &out);
            else r = pUnprot(&in, NULL, NULL, NULL, NULL, 1, &out);
            DWORD e = r ? 0 : GetLastError();
            if (out.pbData) LocalFree(out.pbData);
            snprintf(val, sizeof(val), "dpbad:%u:%d", b, (int)r);
            emit_gle(k, val, e);
        } else if (op == 5 && pPMem && pUMem) {
            static const DWORD kLen[5] = { 16, 32, 15, 0, 64 };
            static const DWORD kFl[3] = { 0 /* SAME_PROCESS */, 1 /* CROSS_PROCESS */, 2 /* SAME_LOGON */ };
            BYTE buf[64], orig[64];
            for (int i = 0; i < 64; i++) { orig[i] = (BYTE)(i * 31 + a); buf[i] = orig[i]; }
            DWORD fl = cc == 8 ? 7u : kFl[a];
            BOOL r1 = pPMem(buf, kLen[b], fl);
            DWORD e = r1 ? 0 : GetLastError();
            int changed = kLen[b] ? memcmp(buf, orig, kLen[b]) != 0 : 0;
            BOOL r2 = r1 ? pUMem(buf, kLen[b], fl) : FALSE;
            int back = r2 ? !memcmp(buf, orig, sizeof(buf)) : -1;
            snprintf(val, sizeof(val), "pmem:%lu:%lu:%d:%d:%d:%d", (unsigned long)kLen[b], (unsigned long)fl, (int)r1, changed, (int)r2, back);
            emit_gle(k, val, e);
        } else if ((op == 6 || op == 7) && pNorm && pIsNorm) {
            WCHAR out[64];
            memset(out, 0, sizeof(out));
            int est = pNorm(kForm[b], kNs[cc], -1, NULL, 0);
            DWORD e1 = GetLastError();
            SetLastError(0);
            int n = pNorm(kForm[b], kNs[cc], -1, out, op == 7 && a == 0 ? 1 : 64);
            DWORD e2 = n > 0 ? 0 : GetLastError();
            uint32_t h = n > 0 && n <= 64 ? fnv(out, (size_t)n * sizeof(WCHAR)) : 0;
            SetLastError(0);
            BOOL isn = pIsNorm(kForm[b], kNs[cc], -1);
            DWORD e3 = GetLastError();
            snprintf(val, sizeof(val), "norm:%d:%u:%d:%lu:%d:%08X:%d:%lu", kForm[b], cc, est, (unsigned long)e1, n, (unsigned)h,
                     (int)isn, (unsigned long)e3);
            emit_gle(k, val, e2);
        } else if ((op == 8 || op == 9) && pToAscii && pToUni) {
            uint32_t ii = cc % 7;
            uint32_t fi = b % 4;
            WCHAR out[128], back[128];
            memset(out, 0, sizeof(out));
            int sq = pToAscii(kIf[fi], kIdn[ii], -1, NULL, 0);
            SetLastError(0);
            int n = pToAscii(kIf[fi], kIdn[ii], -1, out, op == 9 && a == 0 ? 4 : 128);
            DWORD e = n > 0 ? 0 : GetLastError();
            int m = n > 0 ? pToUni(kIf[fi] == 0x100 ? 0 : kIf[fi], out, -1, back, 128) : -1;
            uint32_t h1 = n > 0 && n <= 128 ? fnv(out, (size_t)n * sizeof(WCHAR)) : 0;
            uint32_t h2 = m > 0 && m <= 128 ? fnv(back, (size_t)m * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "idn:%u:%lu:%d:%d:%08X:%d:%08X", ii, (unsigned long)kIf[fi], sq, n, (unsigned)h1, m, (unsigned)h2);
            emit_gle(k, val, e);
        } else if (op == 10 && pToUni) {
            static const WCHAR *const kPuny[4] = { L"xn--bcher-kva.example", L"xn--.example", L"xn--zz!.example", L"plain.example" };
            WCHAR out[128];
            int n = pToUni(kIf[b % 4], kPuny[a + (cc & 1)], -1, out, 128);
            DWORD e = n > 0 ? 0 : GetLastError();
            uint32_t h = n > 0 && n <= 128 ? fnv(out, (size_t)n * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "idnu:%u:%lu:%d:%08X", a + (cc & 1), (unsigned long)kIf[b % 4], n, (unsigned)h);
            emit_gle(k, val, e);
        } else if (op == 11) {
            /* Console presence differs by host: valid creation is logged as ok/GLE only. */
            HANDLE h = INVALID_HANDLE_VALUE;
            BOOL r = FALSE;
            CONSOLE_SCREEN_BUFFER_INFO ci;
            if (b == 0) h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
            else if (b == 1) h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, 0 /* invalid flags */, NULL);
            else if (b == 2) h = CreateConsoleScreenBuffer(GENERIC_ALL, FILE_SHARE_READ, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
            else if (b == 3) h = CreateConsoleScreenBuffer(GENERIC_READ, 0x99, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
            else r = GetConsoleScreenBufferInfo(a == 0 ? INVALID_HANDLE_VALUE : (a == 1 ? NULL : BOGUS_HANDLE), &ci);
            DWORD e = (b < 4 ? h != INVALID_HANDLE_VALUE : r) ? 0 : GetLastError();
            int valid = b < 4 ? h != INVALID_HANDLE_VALUE && h != NULL : (int)r;
            if (b < 4 && valid) CloseHandle(h);
            snprintf(val, sizeof(val), "con:%u:%u:%d", b, b < 4 ? 0 : a, valid);
            emit_gle(k, val, e);
        } else {
            emit(k, "noapi", "0", "-");
        }
        STEP_END(k)
    }
    for (int i = 0; i < 3; i++) if (pb[i].pbData) LocalFree(pb[i].pbData);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep56_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_rpc_ndr();
    fuzz_netapi();
    fuzz_actctx();
    fuzz_psapi_th();
    fuzz_dpapi_idn();
    fflush(stdout);
    return 0;
}
