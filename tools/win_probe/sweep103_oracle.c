/*
 * sweep103_oracle.c - Wave #22 Sweep Pack 103:
 *                     Newly De-stubbed P3 DLLs (MPRAPI/RAS, SNMP/WinSNMP/MGMT, TAPI/ODBC,
 *                     Cluster/Traffic/NDF/ComDB/WSD, MSCMS/Bluetooth/Query/NDDE)
 *                     (5 domains x 200 steps = 1,000 stateful transitions)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s103_mprapi_ras          (200 steps): mprapi.dll (MprInfo*, MprConfig*, MprAdmin*,
 *                                                 RasAdminGetErrorString), rasapi32.dll
 *                                                 (RasValidateEntryName*, RasGetErrorString*,
 *                                                 RasEnumEntries/Devices/Connections*,
 *                                                 RasGetEntryProperties*, RasFree*, export checks).
 *   2. fuzz.s103_snmp_wsnmp_mgmt     (200 steps): snmpapi.dll (SnmpUtilMem*, Oid*, Octets*,
 *                                                 AsnAny*, VarBind*, Ansi/Unicode, SnmpSvc*),
 *                                                 wsnmp32.dll (SnmpStartup/Cleanup, Session,
 *                                                 Entity, Context, Vbl, Pdu, Encode/DecodeMsg),
 *                                                 mgmtapi.dll, inetmib1.dll.
 *   3. fuzz.s103_tapi_odbc           (200 steps): tapi32.dll (lineInitializeEx/Shutdown,
 *                                                 lineNegotiateAPIVersion, lineGetDevCaps*,
 *                                                 lineTranslateAddress*, lineGetCountry*,
 *                                                 phoneInitializeEx/Shutdown, tapiRequestMakeCall
 *                                                 invalid args, tapiGetLocationInfo*),
 *                                                 odbc32.dll, odbccp32.dll (SQLAllocHandle/Free,
 *                                                 EnvAttr, Drivers, DataSources, DiagRec, ValidDSN,
 *                                                 InstallerError, PrivateProfileString, ConfigMode).
 *   4. fuzz.s103_clus_traffic_ndf    (200 steps): clusapi.dll (standalone/invalid paths only),
 *                                                 traffic.dll (TcRegisterClient/Deregister/Enum/
 *                                                 Open/AddFlow/Close validation), ndfapi.dll
 *                                                 (NdfCreate*Incident + NdfCloseIncident, NO UI),
 *                                                 msports.dll (ComDBOpen/Close/GetCurrentPortUsage),
 *                                                 wsdapi.dll (LinkedMemory, XML, Udp/Http, Uri).
 *   5. fuzz.s103_mscms_bth_query_ndde(200 steps): mscms.dll (OpenColorProfile*, CloseColorProfile,
 *                                                 GetStandardColorSpaceProfile*, EnumColorProfiles*,
 *                                                 WcsGetUsePerUserProfiles, InternalRefreshCalibration,
 *                                                 ColorCpl*), bthprops.cpl (CoD map, FindFirstRadio/
 *                                                 Device safe offline), query.dll (CIState,
 *                                                 LocateCatalogs*, CIBuildQueryNode/Tree,
 *                                                 CITextToSelectTree/FullTree*), nddeapi.dll
 *                                                 (NDdeShareEnum/GetInfo/GetErrorString/IsValid*).
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <oaidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
/* Keep frame pointers on x86 so any unexpected stdcall delta cannot corrupt caller ESP on return. */
#pragma optimize("y", off)
#endif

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

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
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
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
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
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))

/* ---- Shared dynamic imports ---- */
static WCHAR   g_tmp[MAX_PATH];
static char    g_tmpA[MAX_PATH];
static HMODULE g_user32;
static HMODULE g_ole32;

static HHOOK   (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL    (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);

static HHOOK g_cbt_hook;

static LRESULT CALLBACK sw103_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw103_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static void com_release(void *p)
{
    if (p) IUnknown_Release((IUnknown *)p);
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    DWORD na = GetTempPathA(MAX_PATH, g_tmpA);
    if (!n || n >= MAX_PATH - 64) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }
    if (!na || na >= MAX_PATH - 64) g_tmpA[0] = 0;
    else if (g_tmpA[na - 1] != '\\') { g_tmpA[na] = '\\'; g_tmpA[na + 1] = 0; }

    g_user32 = LoadLibraryA("user32.dll");
    g_ole32  = LoadLibraryA("ole32.dll");
    LOAD(g_user32, SetWindowsHookExW);
    LOAD(g_user32, UnhookWindowsHookEx);
    LOAD(g_user32, CallNextHookEx);
    LOAD(g_ole32,  CoInitializeEx);
    LOAD(g_ole32,  CoUninitialize);
    LOAD(g_ole32,  CoTaskMemFree);
    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
    cbt_disarm();
    if (p_CoUninitialize) p_CoUninitialize();
}

typedef void (*SW_STEPFN)(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[64], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
            cbt_disarm();
        }
    }
}

/* ============================================================================
 * DOMAIN 1: fuzz.s103_mprapi_ras (200 steps)
 * mprapi.dll + rasapi32.dll (100% read-only / in-memory, ZERO dialing/mutations)
 * ============================================================================ */

#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    CHAR  szEntryName[257];
    DWORD dwFlags;
    CHAR  szPhonebookPath[261];
} S103_RASENTRYNAMEA;

typedef struct {
    DWORD dwSize;
    WCHAR szEntryName[257];
    DWORD dwFlags;
    WCHAR szPhonebookPath[261];
} S103_RASENTRYNAMEW;

typedef struct {
    DWORD dwSize;
    CHAR  szDeviceType[17];
    CHAR  szDeviceName[129];
} S103_RASDEVINFOA;

typedef struct {
    DWORD dwSize;
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
} S103_RASDEVINFOW;
#pragma pack(pop)

_Static_assert(sizeof(S103_RASENTRYNAMEA) == 532, "RASENTRYNAMEA size");
_Static_assert(sizeof(S103_RASENTRYNAMEW) == 1048, "RASENTRYNAMEW size");
_Static_assert(sizeof(S103_RASDEVINFOA) == 152, "RASDEVINFOA size");
_Static_assert(sizeof(S103_RASDEVINFOW) == 296, "RASDEVINFOW size");

static struct {
    HMODULE m_mpr;
    HMODULE m_ras;
    void   *mpr_hdr;
    HANDLE  mpr_cfg;
} D1;

/* mprapi.dll */
static DWORD (WINAPI *p_MprInfoCreate)(DWORD, LPVOID *);
static DWORD (WINAPI *p_MprInfoDelete)(LPVOID);
static DWORD (WINAPI *p_MprInfoBlockQuerySize)(LPVOID);
static DWORD (WINAPI *p_MprInfoDuplicate)(LPVOID, LPVOID *);
static DWORD (WINAPI *p_MprInfoRemoveAll)(LPVOID, LPVOID *);
static DWORD (WINAPI *p_MprInfoBlockFind)(LPVOID, DWORD, LPDWORD, LPDWORD, LPBYTE *);
static DWORD (WINAPI *p_MprInfoBlockAdd)(LPVOID, DWORD, DWORD, DWORD, LPBYTE, LPVOID *);
static DWORD (WINAPI *p_MprInfoBlockSet)(LPVOID, DWORD, DWORD, DWORD, LPBYTE, LPVOID *);
static DWORD (WINAPI *p_MprInfoBlockRemove)(LPVOID, DWORD, LPVOID *);
static DWORD (WINAPI *p_MprConfigServerConnect)(LPWSTR, HANDLE *);
static void  (WINAPI *p_MprConfigServerDisconnect)(HANDLE);
static DWORD (WINAPI *p_MprConfigBufferFree)(LPVOID);
static DWORD (WINAPI *p_MprConfigTransportGetHandle)(HANDLE, DWORD, HANDLE *);
static DWORD (WINAPI *p_MprConfigTransportEnum)(HANDLE, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_MprConfigInterfaceEnum)(HANDLE, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_MprConfigInterfaceGetHandle)(HANDLE, LPWSTR, HANDLE *);
static BOOL  (WINAPI *p_MprAdminIsServiceRunning)(LPWSTR);
static DWORD (WINAPI *p_MprAdminGetErrorString)(DWORD, LPWSTR *);
static DWORD (WINAPI *p_MprAdminBufferFree)(LPVOID);
static DWORD (WINAPI *p_RasAdminGetErrorString)(UINT, LPWSTR, DWORD);

/* rasapi32.dll */
static DWORD (WINAPI *p_RasValidateEntryNameW)(LPCWSTR, LPCWSTR);
static DWORD (WINAPI *p_RasValidateEntryNameA)(LPCSTR, LPCSTR);
static DWORD (WINAPI *p_RasGetErrorStringW)(UINT, LPWSTR, DWORD);
static DWORD (WINAPI *p_RasGetErrorStringA)(UINT, LPSTR, DWORD);
static DWORD (WINAPI *p_RasEnumEntriesW)(LPCWSTR, LPCWSTR, void *, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_RasEnumEntriesA)(LPCSTR, LPCSTR, void *, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_RasEnumDevicesW)(void *, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_RasEnumDevicesA)(void *, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_RasEnumConnectionsW)(void *, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_RasEnumConnectionsA)(void *, LPDWORD, LPDWORD);
static DWORD (WINAPI *p_RasGetEntryPropertiesW)(LPCWSTR, LPCWSTR, void *, LPDWORD, LPBYTE, LPDWORD);
static DWORD (WINAPI *p_RasGetEntryPropertiesA)(LPCSTR, LPCSTR, void *, LPDWORD, LPBYTE, LPDWORD);
static void  (WINAPI *p_RasFreeEapUserIdentityW)(void *);
static void  (WINAPI *p_RasFreeEapUserIdentityA)(void *);
static DWORD (WINAPI *p_RasConnectionNotificationW)(HANDLE, HANDLE, DWORD);

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* MprInfoCreate / Duplicate / RemoveAll / QuerySize / Delete */
        if (!p_MprInfoCreate || !p_MprInfoDelete || !p_MprInfoBlockQuerySize) { snprintf(out, cap, "noexport"); return; }
        DWORD ver = (a & 1) ? 1u : (a % 4);
        void *h = NULL, *dup = NULL, *rem = NULL;
        DWORD r1 = (a % 7 == 0) ? p_MprInfoCreate(ver, NULL) : p_MprInfoCreate(ver, &h);
        DWORD sz1 = h ? p_MprInfoBlockQuerySize(h) : p_MprInfoBlockQuerySize(NULL);
        DWORD r2 = (h && p_MprInfoDuplicate) ? p_MprInfoDuplicate(h, &dup) : 0xFFFFFFFFu;
        DWORD sz2 = dup ? p_MprInfoBlockQuerySize(dup) : 0;
        DWORD r3 = (h && p_MprInfoRemoveAll) ? p_MprInfoRemoveAll(h, &rem) : 0xFFFFFFFFu;
        if (rem) p_MprInfoDelete(rem);
        if (dup) p_MprInfoDelete(dup);
        if (h) {
            if (D1.mpr_hdr) p_MprInfoDelete(D1.mpr_hdr);
            D1.mpr_hdr = h;
        }
        snprintf(out, cap, "mi_cr:%lu:%lu:%lu:%lu:%lu", H(r1), H(sz1), H(r2), H(sz2), H(r3));
        return;
    }
    case 1: { /* MprInfoBlockAdd / Find / Set / Remove stateful */
        if (!p_MprInfoBlockAdd || !p_MprInfoBlockFind || !p_MprInfoBlockSet || !p_MprInfoBlockRemove) {
            snprintf(out, cap, "noexport"); return;
        }
        if (!D1.mpr_hdr && p_MprInfoCreate) p_MprInfoCreate(1, &D1.mpr_hdr);
        DWORD ty = 0x100u + (a % 6u);
        BYTE payload[16];
        DWORD i;
        for (i = 0; i < 16; i++) payload[i] = (BYTE)((b + i * 7u) & 0xFFu);
        DWORD item_sz = 4u + (c % 3u) * 4u;
        DWORD item_cnt = 1u + (b % 2u);
        void *nh = NULL;
        DWORD r_add = p_MprInfoBlockAdd(D1.mpr_hdr, ty, item_sz, item_cnt, payload, &nh);
        if (r_add == NO_ERROR && nh) {
            p_MprInfoDelete(D1.mpr_hdr);
            D1.mpr_hdr = nh;
        }
        DWORD fsz = 0, fcnt = 0;
        BYTE *fdata = NULL;
        DWORD r_find = p_MprInfoBlockFind(D1.mpr_hdr, ty, &fsz, &fcnt, &fdata);
        DWORD r_set = 0xFFFFFFFFu, r_rem = 0xFFFFFFFFu;
        if (a & 1) {
            payload[0] ^= 0x5Au;
            nh = NULL;
            r_set = p_MprInfoBlockSet(D1.mpr_hdr, ty, item_sz, 1, payload, &nh);
            if (r_set == NO_ERROR && nh) { p_MprInfoDelete(D1.mpr_hdr); D1.mpr_hdr = nh; }
        } else if ((b % 3) == 0) {
            nh = NULL;
            r_rem = p_MprInfoBlockRemove(D1.mpr_hdr, ty, &nh);
            if (r_rem == NO_ERROR && nh) { p_MprInfoDelete(D1.mpr_hdr); D1.mpr_hdr = nh; }
        }
        DWORD qsz = D1.mpr_hdr ? p_MprInfoBlockQuerySize(D1.mpr_hdr) : 0;
        snprintf(out, cap, "mi_blk:%lu:%lu:%lu:%lu:%d:%lu:%lu:%d",
                 H(r_add), H(r_find), H(fsz), H(fcnt), fdata != NULL, H(r_set), H(r_rem), qsz > 0);
        return;
    }
    case 2: { /* MprInfo invalid args */
        if (!p_MprInfoBlockFind || !p_MprInfoBlockAdd || !p_MprInfoBlockRemove) { snprintf(out, cap, "noexport"); return; }
        void *nh = NULL;
        DWORD fsz = 0, fcnt = 0;
        BYTE *fdata = NULL;
        DWORD r1 = p_MprInfoBlockFind(NULL, 1, &fsz, &fcnt, &fdata);
        DWORD r2 = p_MprInfoBlockAdd(NULL, 1, 4, 1, (BYTE *)&fsz, &nh);
        DWORD r3 = p_MprInfoBlockRemove(NULL, 1, &nh);
        DWORD r4 = p_MprInfoDelete ? p_MprInfoDelete(NULL) : 0xFFFFFFFFu;
        DWORD r5 = p_MprInfoDuplicate ? p_MprInfoDuplicate(NULL, &nh) : 0xFFFFFFFFu;
        snprintf(out, cap, "mi_inv:%lu:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4), H(r5));
        return;
    }
    case 3: { /* MprConfigServerConnect + Transport/Interface read-only queries */
        if (!p_MprConfigServerConnect) { snprintf(out, cap, "noexport"); return; }
        DWORD rc = NO_ERROR;
        if (!D1.mpr_cfg) rc = p_MprConfigServerConnect(NULL, &D1.mpr_cfg);
        DWORD r_null = p_MprConfigServerConnect(NULL, NULL);
        HANDLE htr = NULL, hif = NULL;
        DWORD r_tr = (D1.mpr_cfg && p_MprConfigTransportGetHandle)
                     ? p_MprConfigTransportGetHandle(D1.mpr_cfg, (a & 1) ? 0x21u /* PID_IP */ : 0x9999u, &htr) : 0xFFFFFFFFu;
        DWORD r_if = (D1.mpr_cfg && p_MprConfigInterfaceGetHandle)
                     ? p_MprConfigInterfaceGetHandle(D1.mpr_cfg, L"TitaniaNoSuchIf_103", &hif) : 0xFFFFFFFFu;
        DWORD r_enum = 0xFFFFFFFFu, nread = 0, ntot = 0, res = 0;
        LPBYTE buf = NULL;
        if (D1.mpr_cfg && (b & 1) && p_MprConfigTransportEnum) {
            r_enum = p_MprConfigTransportEnum(D1.mpr_cfg, 0, &buf, (DWORD)-1, &nread, &ntot, &res);
            if (buf && p_MprConfigBufferFree) p_MprConfigBufferFree(buf);
        } else if (D1.mpr_cfg && p_MprConfigInterfaceEnum) {
            r_enum = p_MprConfigInterfaceEnum(D1.mpr_cfg, 0, &buf, (DWORD)-1, &nread, &ntot, &res);
            if (buf && p_MprConfigBufferFree) p_MprConfigBufferFree(buf);
        }
        snprintf(out, cap, "mcfg:%lu:%lu:%lu:%d:%lu:%lu:%d",
                 H(rc), H(r_null), H(r_tr), htr != NULL, H(r_if), H(r_enum), nread > 0);
        return;
    }
    case 4: { /* MprAdminIsServiceRunning / MprAdminGetErrorString / RasAdminGetErrorString */
        static const DWORD errs[] = { 600, 601, 602, 623, 632, 691, 900, 0, 99999 };
        DWORD code = errs[a % 9];
        BOOL run = p_MprAdminIsServiceRunning ? p_MprAdminIsServiceRunning(NULL) : -1;
        LPWSTR estr = NULL;
        DWORD r1 = p_MprAdminGetErrorString ? p_MprAdminGetErrorString(code, (b % 6 == 0) ? NULL : &estr) : 0xFFFFFFFFu;
        int len1 = (r1 == NO_ERROR && estr) ? (wcslen(estr) > 0) : 0;
        if (estr && p_MprAdminBufferFree) p_MprAdminBufferFree(estr);
        WCHAR rbuf[128];
        memset(rbuf, 0, sizeof(rbuf));
        DWORD r2 = p_RasAdminGetErrorString ? p_RasAdminGetErrorString(code, (c % 6 == 0) ? NULL : rbuf, (c % 5 == 0) ? 0 : 128) : 0xFFFFFFFFu;
        int len2 = (r2 == NO_ERROR && rbuf[0] != 0) ? 1 : 0;
        snprintf(out, cap, "madm:%d:%lu:%d:%lu:%d", run ? 1 : 0, H(r1), len1, H(r2), len2);
        return;
    }
    case 5: { /* RasValidateEntryNameW / A */
        if (!p_RasValidateEntryNameW || !p_RasValidateEntryNameA) { snprintf(out, cap, "noexport"); return; }
        static const WCHAR *wnames[] = {
            L"MyVpn", L"Corp_VPN-1", L"", L" leading", L"bad?name", L"bad:name", L"bad\\name", NULL
        };
        static const char *anames[] = {
            "MyVpn", "Corp_VPN-1", "", " leading", "bad?name", "bad:name", "bad\\name", NULL
        };
        WCHAR longw[270];
        DWORD idx = a % 9;
        DWORD rw, ra;
        if (idx == 8) {
            wmemset(longw, L'A', 265);
            longw[265] = 0;
            rw = p_RasValidateEntryNameW(NULL, longw);
            ra = p_RasValidateEntryNameA(NULL, "ok_entry");
        } else {
            rw = p_RasValidateEntryNameW(NULL, wnames[idx]);
            ra = p_RasValidateEntryNameA(NULL, anames[idx]);
        }
        snprintf(out, cap, "rval:%lu:%lu:%lu", H(idx), H(rw), H(ra));
        return;
    }
    case 6: { /* RasGetErrorStringW / A */
        if (!p_RasGetErrorStringW || !p_RasGetErrorStringA) { snprintf(out, cap, "noexport"); return; }
        static const UINT codes[] = { 600, 601, 602, 603, 621, 623, 632, 691, 0, 99999 };
        UINT code = codes[a % 10];
        DWORD cch = (b % 4 == 0) ? 0u : ((b % 4 == 1) ? 4u : 256u);
        WCHAR wb[256];
        char  ab[256];
        memset(wb, 0, sizeof(wb));
        memset(ab, 0, sizeof(ab));
        DWORD rw = p_RasGetErrorStringW(code, (c % 7 == 0) ? NULL : wb, cch);
        DWORD ra = p_RasGetErrorStringA(code, (c % 7 == 0) ? NULL : ab, cch);
        snprintf(out, cap, "rerr:%u:%lu:%lu:%d:%lu:%d", code, H(cch), H(rw), wb[0] != 0, H(ra), ab[0] != 0);
        return;
    }
    case 7: { /* RasEnumEntriesW / A (nonexistent pbk in TEMP + size queries) */
        if (!p_RasEnumEntriesW || !p_RasEnumEntriesA) { snprintf(out, cap, "noexport"); return; }
        WCHAR pbkw[MAX_PATH + 32];
        char  pbka[MAX_PATH + 32];
        _snwprintf(pbkw, MAX_PATH + 32, L"%stit_no_such_103.pbk", g_tmp);
        snprintf(pbka, sizeof(pbka), "%stit_no_such_103.pbk", g_tmpA);
        S103_RASENTRYNAMEW ew;
        S103_RASENTRYNAMEA ea;
        memset(&ew, 0, sizeof(ew));
        memset(&ea, 0, sizeof(ea));
        ew.dwSize = (b % 4 == 0) ? 4u : (DWORD)sizeof(ew);
        ea.dwSize = (b % 4 == 0) ? 4u : (DWORD)sizeof(ea);
        DWORD cbw = (c % 3 == 0) ? 0u : (DWORD)sizeof(ew), cntw = 99;
        DWORD cba = (c % 3 == 0) ? 0u : (DWORD)sizeof(ea), cnta = 99;
        DWORD rw = p_RasEnumEntriesW(NULL, (a & 1) ? pbkw : NULL, (c % 5 == 0) ? NULL : &ew, &cbw, &cntw);
        DWORD ra = p_RasEnumEntriesA(NULL, (a & 1) ? pbka : NULL, (c % 5 == 0) ? NULL : &ea, &cba, &cnta);
        snprintf(out, cap, "reen:%lu:%d:%d:%lu:%d:%d", H(rw), cbw > 0, cntw > 0 && cntw != 99, H(ra), cba > 0, cnta > 0 && cnta != 99);
        return;
    }
    case 8: { /* RasEnumDevicesW/A + RasEnumConnectionsW/A (read-only, normalized) */
        S103_RASDEVINFOW dw[4];
        S103_RASDEVINFOA da[4];
        BYTE conn[1408];
        memset(dw, 0, sizeof(dw));
        memset(da, 0, sizeof(da));
        memset(conn, 0, sizeof(conn));
        dw[0].dwSize = (a % 4 == 0) ? 8u : (DWORD)sizeof(S103_RASDEVINFOW);
        da[0].dwSize = (a % 4 == 0) ? 8u : (DWORD)sizeof(S103_RASDEVINFOA);
        DWORD cbdw = (b % 3 == 0) ? 0u : (DWORD)sizeof(dw), ndw = 0;
        DWORD cbda = (b % 3 == 0) ? 0u : (DWORD)sizeof(da), nda = 0;
        DWORD r1 = p_RasEnumDevicesW ? p_RasEnumDevicesW((c % 5 == 0) ? NULL : dw, &cbdw, &ndw) : 0xFFFFFFFFu;
        DWORD r2 = p_RasEnumDevicesA ? p_RasEnumDevicesA((c % 5 == 0) ? NULL : da, &cbda, &nda) : 0xFFFFFFFFu;
        DWORD csize = (DWORD)(sizeof(void *) == 8 ? 1372u : 1368u);
        *(DWORD *)conn = (a % 4 == 0) ? 8u : csize;
        DWORD cbc = (b % 3 == 0) ? 0u : csize, nc = 0;
        DWORD r3 = p_RasEnumConnectionsW ? p_RasEnumConnectionsW((c % 5 == 0) ? NULL : conn, &cbc, &nc) : 0xFFFFFFFFu;
        snprintf(out, cap, "redev:%lu:%d:%lu:%d:%lu:%d", H(r1), ndw > 0, H(r2), nda > 0, H(r3), nc > 0);
        return;
    }
    case 9: { /* RasGetEntryPropertiesW/A + RasFreeEapUserIdentity + RasConnectionNotification + export presence */
        BYTE buf[4096];
        memset(buf, 0, sizeof(buf));
        DWORD cb = (a % 3 == 0) ? 0u : 16u;
        *(DWORD *)buf = (b % 3 == 0) ? 4u : 0u;
        WCHAR pbkw[MAX_PATH];
        _snwprintf(pbkw, MAX_PATH, L"%stit_no_such_103.pbk", g_tmp);
        DWORD r1 = p_RasGetEntryPropertiesW ? p_RasGetEntryPropertiesW(pbkw, L"NoSuchEntry", (c & 1) ? buf : NULL, &cb, NULL, NULL) : 0xFFFFFFFFu;
        DWORD cb2 = 0;
        DWORD r2 = p_RasGetEntryPropertiesA ? p_RasGetEntryPropertiesA(NULL, NULL, NULL, &cb2, NULL, NULL) : 0xFFFFFFFFu;
        if (p_RasFreeEapUserIdentityW) p_RasFreeEapUserIdentityW(NULL);
        if (p_RasFreeEapUserIdentityA) p_RasFreeEapUserIdentityA(NULL);
        DWORD r3 = p_RasConnectionNotificationW ? p_RasConnectionNotificationW((HANDLE)(uintptr_t)0xDEADBEEFu, NULL, 1) : 0xFFFFFFFFu;
        int ex_scr = (D1.m_ras && GetProcAddress(D1.m_ras, "RasScriptInit") != NULL) ? 1 : 0;
        int ex_reg = (D1.m_ras && GetProcAddress(D1.m_ras, "RasRegisterEntryChangeNotification") != NULL) ? 1 : 0;
        snprintf(out, cap, "rprop:%lu:%lu:%d:%lu:%d:%d", H(r1), H(r2), cb2 > 0, H(r3), ex_scr, ex_reg);
        return;
    }
    }
}

static void fuzz_s103_mprapi_ras(void)
{
    int ok;
    memset(&D1, 0, sizeof(D1));
    GUARD_TRY
    D1.m_mpr = LoadLibraryA("mprapi.dll");
    D1.m_ras = LoadLibraryA("rasapi32.dll");
    LOAD(D1.m_mpr, MprInfoCreate);
    LOAD(D1.m_mpr, MprInfoDelete);
    LOAD(D1.m_mpr, MprInfoBlockQuerySize);
    LOAD(D1.m_mpr, MprInfoDuplicate);
    LOAD(D1.m_mpr, MprInfoRemoveAll);
    LOAD(D1.m_mpr, MprInfoBlockFind);
    LOAD(D1.m_mpr, MprInfoBlockAdd);
    LOAD(D1.m_mpr, MprInfoBlockSet);
    LOAD(D1.m_mpr, MprInfoBlockRemove);
    LOAD(D1.m_mpr, MprConfigServerConnect);
    LOAD(D1.m_mpr, MprConfigServerDisconnect);
    LOAD(D1.m_mpr, MprConfigBufferFree);
    LOAD(D1.m_mpr, MprConfigTransportGetHandle);
    LOAD(D1.m_mpr, MprConfigTransportEnum);
    LOAD(D1.m_mpr, MprConfigInterfaceEnum);
    LOAD(D1.m_mpr, MprConfigInterfaceGetHandle);
    LOAD(D1.m_mpr, MprAdminIsServiceRunning);
    LOAD(D1.m_mpr, MprAdminGetErrorString);
    LOAD(D1.m_mpr, MprAdminBufferFree);
    LOAD(D1.m_mpr, RasAdminGetErrorString);

    LOAD(D1.m_ras, RasValidateEntryNameW);
    LOAD(D1.m_ras, RasValidateEntryNameA);
    LOAD(D1.m_ras, RasGetErrorStringW);
    LOAD(D1.m_ras, RasGetErrorStringA);
    LOAD(D1.m_ras, RasEnumEntriesW);
    LOAD(D1.m_ras, RasEnumEntriesA);
    LOAD(D1.m_ras, RasEnumDevicesW);
    LOAD(D1.m_ras, RasEnumDevicesA);
    LOAD(D1.m_ras, RasEnumConnectionsW);
    LOAD(D1.m_ras, RasEnumConnectionsA);
    LOAD(D1.m_ras, RasGetEntryPropertiesW);
    LOAD(D1.m_ras, RasGetEntryPropertiesA);
    LOAD(D1.m_ras, RasFreeEapUserIdentityW);
    LOAD(D1.m_ras, RasFreeEapUserIdentityA);
    LOAD(D1.m_ras, RasConnectionNotificationW);
    GUARD_END

    ok = (D1.m_mpr != NULL || D1.m_ras != NULL);
    run_domain("s103_mprapi_ras", 0x1030101ULL, 10, ok, "nodll", d1_step);

    GUARD_TRY
    if (D1.mpr_hdr && p_MprInfoDelete) p_MprInfoDelete(D1.mpr_hdr);
    if (D1.mpr_cfg && p_MprConfigServerDisconnect) p_MprConfigServerDisconnect(D1.mpr_cfg);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 2: fuzz.s103_snmp_wsnmp_mgmt (200 steps)
 * snmpapi.dll, wsnmp32.dll, mgmtapi.dll, inetmib1.dll
 * ============================================================================ */

#pragma pack(push, 4)
typedef struct {
    UINT  idLength;
    UINT *ids;
} S103_AsnOid;

typedef struct {
    BYTE *stream;
    UINT  length;
    BOOL  dynamic;
} S103_AsnOctets;

typedef struct {
    BYTE asnType;
    union {
        LONG           number;
        ULONG          unsigned32;
        ULARGE_INTEGER counter64;
        S103_AsnOctets string;
        S103_AsnOid    object;
    } asnValue;
} S103_AsnAny;

typedef struct {
    S103_AsnOid name;
    S103_AsnAny value;
} S103_SnmpVb;

typedef struct {
    S103_SnmpVb *list;
    UINT         len;
} S103_SnmpVbl;
#pragma pack(pop)

_Static_assert(sizeof(S103_AsnOid) == (sizeof(void *) == 8 ? 12 : 8), "AsnOid size");
_Static_assert(sizeof(S103_AsnOctets) == (sizeof(void *) == 8 ? 16 : 12), "AsnOctets size");
_Static_assert(sizeof(S103_AsnAny) == (sizeof(void *) == 8 ? 20 : 16), "AsnAny size");
_Static_assert(sizeof(S103_SnmpVb) == (sizeof(void *) == 8 ? 32 : 24), "SnmpVb size");
_Static_assert(sizeof(S103_SnmpVbl) == (sizeof(void *) == 8 ? 12 : 8), "SnmpVbl size");

typedef struct {
    uint32_t len;
    BYTE    *ptr;
} S103_smiOCTETS;

typedef struct {
    uint32_t  len;
    uint32_t *ptr;
} S103_smiOID;

typedef struct {
    uint32_t syntax;
    union {
        int32_t        sNumber;
        uint32_t       uNumber;
        struct { uint32_t hipart; uint32_t lopart; } hNumber;
        S103_smiOCTETS string;
        S103_smiOID    oid;
        BYTE           empty;
    } value;
} S103_smiVALUE;

typedef struct {
    char     vendorName[64];
    char     vendorContact[64];
    char     vendorVersionId[32];
    char     vendorVersionDate[32];
    uint32_t vendorEnterprise;
} S103_smiVENDORINFO;

_Static_assert(sizeof(S103_smiOCTETS) == (sizeof(void *) == 8 ? 16 : 8), "smiOCTETS size");
_Static_assert(sizeof(S103_smiOID) == (sizeof(void *) == 8 ? 16 : 8), "smiOID size");
_Static_assert(sizeof(S103_smiVALUE) == (sizeof(void *) == 8 ? 24 : 12), "smiVALUE size");
_Static_assert(sizeof(S103_smiVENDORINFO) == 196, "smiVENDORINFO size");

static DWORD CALLBACK s103_wsnmp_cb(HANDLE sess, HWND hw, UINT msg, WPARAM wp, LPARAM lp, LPVOID data)
{
    (void)sess; (void)hw; (void)msg; (void)wp; (void)lp; (void)data;
    return 1;
}

static struct {
    HMODULE m_snmp;
    HMODULE m_wsnmp;
    HMODULE m_mgmt;
    HMODULE m_mib;
    int     wsnmp_started;
    HANDLE  ws_sess;
    int     mib_inited;
} D2;

/* snmpapi.dll */
static LPVOID (WINAPI *p_SnmpUtilMemAlloc)(UINT);
static LPVOID (WINAPI *p_SnmpUtilMemReAlloc)(LPVOID, UINT);
static void   (WINAPI *p_SnmpUtilMemFree)(LPVOID);
static INT    (WINAPI *p_SnmpUtilOidCpy)(S103_AsnOid *, S103_AsnOid *);
static INT    (WINAPI *p_SnmpUtilOidAppend)(S103_AsnOid *, S103_AsnOid *);
static INT    (WINAPI *p_SnmpUtilOidCmp)(S103_AsnOid *, S103_AsnOid *);
static INT    (WINAPI *p_SnmpUtilOidNCmp)(S103_AsnOid *, S103_AsnOid *, UINT);
static void   (WINAPI *p_SnmpUtilOidFree)(S103_AsnOid *);
static LPSTR  (WINAPI *p_SnmpUtilOidToA)(S103_AsnOid *);
static LPSTR  (WINAPI *p_SnmpUtilIdsToA)(UINT *, UINT);
static INT    (WINAPI *p_SnmpUtilOctetsCpy)(S103_AsnOctets *, S103_AsnOctets *);
static INT    (WINAPI *p_SnmpUtilOctetsCmp)(S103_AsnOctets *, S103_AsnOctets *);
static INT    (WINAPI *p_SnmpUtilOctetsNCmp)(S103_AsnOctets *, S103_AsnOctets *, UINT);
static void   (WINAPI *p_SnmpUtilOctetsFree)(S103_AsnOctets *);
static INT    (WINAPI *p_SnmpUtilAsnAnyCpy)(S103_AsnAny *, S103_AsnAny *);
static void   (WINAPI *p_SnmpUtilAsnAnyFree)(S103_AsnAny *);
static INT    (WINAPI *p_SnmpUtilVarBindCpy)(S103_SnmpVb *, S103_SnmpVb *);
static void   (WINAPI *p_SnmpUtilVarBindFree)(S103_SnmpVb *);
static INT    (WINAPI *p_SnmpUtilVarBindListCpy)(S103_SnmpVbl *, S103_SnmpVbl *);
static void   (WINAPI *p_SnmpUtilVarBindListFree)(S103_SnmpVbl *);
static INT    (WINAPI *p_SnmpUtilAnsiToUnicode)(LPWSTR *, LPSTR, BOOLEAN);
static INT    (WINAPI *p_SnmpUtilUnicodeToAnsi)(LPSTR *, LPWSTR, BOOLEAN);
static BOOL   (WINAPI *p_SnmpSvcAddrIsIpx)(LPSTR, char *, char *);
static BOOL   (WINAPI *p_SnmpSvcAddrToSocket)(LPSTR, void *);

/* wsnmp32.dll */
static DWORD  (WINAPI *p_SnmpStartup)(uint32_t *, uint32_t *, uint32_t *, uint32_t *, uint32_t *);
static DWORD  (WINAPI *p_SnmpCleanup)(void);
static HANDLE (WINAPI *p_SnmpCreateSession)(HWND, UINT, void *, LPVOID);
static DWORD  (WINAPI *p_SnmpClose)(HANDLE);
static DWORD  (WINAPI *p_SnmpGetTranslateMode)(uint32_t *);
static DWORD  (WINAPI *p_SnmpSetTranslateMode)(uint32_t);
static DWORD  (WINAPI *p_SnmpGetRetransmitMode)(uint32_t *);
static DWORD  (WINAPI *p_SnmpSetRetransmitMode)(uint32_t);
static DWORD  (WINAPI *p_SnmpGetVendorInfo)(S103_smiVENDORINFO *);
static DWORD  (WINAPI *p_SnmpGetLastError)(HANDLE);
static DWORD  (WINAPI *p_SnmpStrToOid)(LPCSTR, S103_smiOID *);
static DWORD  (WINAPI *p_SnmpOidToStr)(const S103_smiOID *, uint32_t, LPSTR);
static DWORD  (WINAPI *p_SnmpOidCompare)(const S103_smiOID *, const S103_smiOID *, uint32_t, int32_t *);
static DWORD  (WINAPI *p_SnmpOidCopy)(const S103_smiOID *, S103_smiOID *);
static DWORD  (WINAPI *p_SnmpFreeDescriptor)(uint32_t, void *);
static HANDLE (WINAPI *p_SnmpStrToEntity)(HANDLE, LPCSTR);
static DWORD  (WINAPI *p_SnmpEntityToStr)(HANDLE, uint32_t, LPSTR);
static DWORD  (WINAPI *p_SnmpFreeEntity)(HANDLE);
static HANDLE (WINAPI *p_SnmpStrToContext)(HANDLE, const S103_smiOCTETS *);
static DWORD  (WINAPI *p_SnmpContextToStr)(HANDLE, S103_smiOCTETS *);
static DWORD  (WINAPI *p_SnmpFreeContext)(HANDLE);
static HANDLE (WINAPI *p_SnmpCreateVbl)(HANDLE, const S103_smiOID *, const S103_smiVALUE *);
static HANDLE (WINAPI *p_SnmpDuplicateVbl)(HANDLE, HANDLE);
static DWORD  (WINAPI *p_SnmpCountVbl)(HANDLE);
static DWORD  (WINAPI *p_SnmpGetVb)(HANDLE, uint32_t, S103_smiOID *, S103_smiVALUE *);
static DWORD  (WINAPI *p_SnmpSetVb)(HANDLE, uint32_t, const S103_smiOID *, const S103_smiVALUE *);
static DWORD  (WINAPI *p_SnmpDeleteVb)(HANDLE, uint32_t);
static DWORD  (WINAPI *p_SnmpFreeVbl)(HANDLE);
static HANDLE (WINAPI *p_SnmpCreatePdu)(HANDLE, int32_t, int32_t, int32_t, int32_t, HANDLE);
static DWORD  (WINAPI *p_SnmpGetPduData)(HANDLE, int32_t *, int32_t *, int32_t *, int32_t *, HANDLE *);
static DWORD  (WINAPI *p_SnmpSetPduData)(HANDLE, const int32_t *, const int32_t *, const int32_t *, const int32_t *, const HANDLE *);
static HANDLE (WINAPI *p_SnmpDuplicatePdu)(HANDLE, HANDLE);
static DWORD  (WINAPI *p_SnmpFreePdu)(HANDLE);
static DWORD  (WINAPI *p_SnmpEncodeMsg)(HANDLE, HANDLE, HANDLE, HANDLE, HANDLE, S103_smiOCTETS *);
static DWORD  (WINAPI *p_SnmpDecodeMsg)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *, const S103_smiOCTETS *);

/* mgmtapi.dll */
static BOOL   (WINAPI *p_SnmpMgrStrToOid)(LPSTR, S103_AsnOid *);
static BOOL   (WINAPI *p_SnmpMgrOidToStr)(S103_AsnOid *, LPSTR *);

/* inetmib1.dll */
static BOOL   (WINAPI *p_SnmpExtensionInit)(DWORD, HANDLE *, S103_AsnOid *);
static BOOL   (WINAPI *p_SnmpExtensionQuery)(BYTE, S103_SnmpVbl *, int32_t *, int32_t *);

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* SnmpUtilMemAlloc / ReAlloc / Free */
        if (!p_SnmpUtilMemAlloc || !p_SnmpUtilMemReAlloc || !p_SnmpUtilMemFree) { snprintf(out, cap, "noexport"); return; }
        UINT sz1 = (a % 5 == 0) ? 0u : (16u + (a % 256u));
        UINT sz2 = 32u + (b % 512u);
        BYTE *p = (BYTE *)p_SnmpUtilMemAlloc(sz1);
        int ok1 = (p != NULL);
        if (p && sz1 > 0) memset(p, 0x5A, sz1);
        BYTE *q = (BYTE *)p_SnmpUtilMemReAlloc(p, sz2);
        int ok2 = (q != NULL);
        int kept = (q && ok1 && sz1 > 0 && q[0] == 0x5A && q[sz1 - 1] == 0x5A);
        if (q) p_SnmpUtilMemFree(q);
        else if (p) p_SnmpUtilMemFree(p);
        p_SnmpUtilMemFree(NULL);
        snprintf(out, cap, "smem:%u:%u:%d:%d:%d", sz1, sz2, ok1, ok2, kept);
        return;
    }
    case 1: { /* SnmpUtilOidCpy / Append / Cmp / NCmp / OidToA / IdsToA / Free */
        if (!p_SnmpUtilOidCpy || !p_SnmpUtilOidAppend || !p_SnmpUtilOidCmp || !p_SnmpUtilOidNCmp || !p_SnmpUtilOidFree) {
            snprintf(out, cap, "noexport"); return;
        }
        UINT base[] = { 1, 3, 6, 1, 2, 1 };
        UINT suf[]  = { 1u + (a % 5u), (b % 10u) };
        S103_AsnOid o1 = { 6, base }, o2 = { 2, suf }, dst = { 0, NULL };
        INT rc1 = p_SnmpUtilOidCpy(&dst, &o1);
        INT rc2 = p_SnmpUtilOidAppend(&dst, &o2);
        INT cmp1 = p_SnmpUtilOidCmp(&dst, &o1);
        INT cmp2 = p_SnmpUtilOidNCmp(&dst, &o1, 6);
        INT cmp3 = p_SnmpUtilOidCmp(&dst, &dst);
        LPSTR s = p_SnmpUtilOidToA ? p_SnmpUtilOidToA(&dst) : NULL;
        LPSTR s2 = p_SnmpUtilIdsToA ? p_SnmpUtilIdsToA(base, 4) : NULL;
        snprintf(out, cap, "soid:%d:%d:%d:%d:%d:%s:%s", rc1, rc2, (cmp1 > 0) - (cmp1 < 0), cmp2, cmp3, s ? s : "-", s2 ? s2 : "-");
        p_SnmpUtilOidFree(&dst);
        return;
    }
    case 2: { /* SnmpUtilOctets* + SnmpUtilAsnAny* */
        if (!p_SnmpUtilOctetsCpy || !p_SnmpUtilOctetsCmp || !p_SnmpUtilOctetsFree || !p_SnmpUtilAsnAnyCpy || !p_SnmpUtilAsnAnyFree) {
            snprintf(out, cap, "noexport"); return;
        }
        BYTE d1[] = { 'a', 'b', 'c', (BYTE)('0' + (a % 10)) };
        BYTE d2[] = { 'a', 'b', 'c', (BYTE)('0' + (b % 10)) };
        S103_AsnOctets o1 = { d1, 4, FALSE }, o2 = { d2, 4, FALSE }, oc = { NULL, 0, FALSE };
        INT rc1 = p_SnmpUtilOctetsCpy(&oc, &o1);
        INT cm1 = p_SnmpUtilOctetsCmp(&oc, &o2);
        INT cm2 = p_SnmpUtilOctetsNCmp ? p_SnmpUtilOctetsNCmp(&oc, &o2, 3) : 99;
        p_SnmpUtilOctetsFree(&oc);

        S103_AsnAny src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        UINT oid_ids[] = { 1, 3, 6, 1 };
        switch (c % 4) {
        case 0: src.asnType = 0x02; src.asnValue.number = (LONG)(a - 1000); break;
        case 1: src.asnType = 0x04; src.asnValue.string.stream = d1; src.asnValue.string.length = 4; break;
        case 2: src.asnType = 0x06; src.asnValue.object.ids = oid_ids; src.asnValue.object.idLength = 4; break;
        default: src.asnType = 0x05; break; /* NULL */
        }
        INT rc2 = p_SnmpUtilAsnAnyCpy(&dst, &src);
        BYTE out_ty = dst.asnType;
        p_SnmpUtilAsnAnyFree(&dst);
        snprintf(out, cap, "soct:%d:%d:%d:%d:%u", rc1, (cm1 > 0) - (cm1 < 0), cm2, rc2, (unsigned)out_ty);
        return;
    }
    case 3: { /* SnmpUtilVarBind* + VarBindList* */
        if (!p_SnmpUtilVarBindCpy || !p_SnmpUtilVarBindFree || !p_SnmpUtilVarBindListCpy || !p_SnmpUtilVarBindListFree) {
            snprintf(out, cap, "noexport"); return;
        }
        UINT ids1[] = { 1, 3, 6, 1, 2, 1, 1, 1 };
        S103_SnmpVb vb1, vbc;
        memset(&vb1, 0, sizeof(vb1));
        memset(&vbc, 0, sizeof(vbc));
        vb1.name.ids = ids1; vb1.name.idLength = 8;
        vb1.value.asnType = 0x02;
        vb1.value.asnValue.number = (LONG)(a % 1000);
        INT r1 = p_SnmpUtilVarBindCpy(&vbc, &vb1);
        S103_SnmpVbl vbl1 = { &vbc, 1 }, vbl2 = { NULL, 0 };
        INT r2 = p_SnmpUtilVarBindListCpy(&vbl2, &vbl1);
        UINT l2 = vbl2.len;
        LONG v2 = (vbl2.list && vbl2.len > 0) ? vbl2.list[0].value.asnValue.number : -1;
        p_SnmpUtilVarBindListFree(&vbl2);
        p_SnmpUtilVarBindFree(&vbc);
        snprintf(out, cap, "svb:%d:%d:%u:%ld", r1, r2, l2, (long)v2);
        return;
    }
    case 4: { /* SnmpUtilAnsiToUnicode / UnicodeToAnsi / SnmpSvcAddrIsIpx / AddrToSocket */
        LPWSTR ws = NULL;
        LPSTR  as = NULL;
        INT r1 = p_SnmpUtilAnsiToUnicode ? p_SnmpUtilAnsiToUnicode(&ws, "titania.snmp", TRUE) : -1;
        INT r2 = (ws && p_SnmpUtilUnicodeToAnsi) ? p_SnmpUtilUnicodeToAnsi(&as, ws, TRUE) : -1;
        int eq = (as && strcmp(as, "titania.snmp") == 0);
        if (ws && p_SnmpUtilMemFree) p_SnmpUtilMemFree(ws);
        if (as && p_SnmpUtilMemFree) p_SnmpUtilMemFree(as);
        char net[4], node[6];
        BOOL ipx1 = p_SnmpSvcAddrIsIpx ? p_SnmpSvcAddrIsIpx((a & 1) ? "00000001.001122334455" : "not-an-ipx", net, node) : -1;
        BYTE sock[32];
        memset(sock, 0, sizeof(sock));
        BOOL s2s = p_SnmpSvcAddrToSocket ? p_SnmpSvcAddrToSocket((b & 1) ? "127.0.0.1" : "999.999.999.999", sock) : -1;
        snprintf(out, cap, "sstr:%d:%d:%d:%d:%d", r1, r2, eq, ipx1 ? 1 : 0, s2s ? 1 : 0);
        return;
    }
    case 5: { /* wsnmp32: Modes + VendorInfo + Oid Str/Cmp/Copy */
        if (!D2.wsnmp_started) { snprintf(out, cap, "nows"); return; }
        uint32_t tm = 0, rm = 0;
        DWORD r1 = p_SnmpSetTranslateMode ? p_SnmpSetTranslateMode((a & 1) ? 1u : 2u) : 0;
        DWORD r2 = p_SnmpGetTranslateMode ? p_SnmpGetTranslateMode(&tm) : 0;
        DWORD r3 = p_SnmpSetRetransmitMode ? p_SnmpSetRetransmitMode(b & 1u) : 0;
        DWORD r4 = p_SnmpGetRetransmitMode ? p_SnmpGetRetransmitMode(&rm) : 0;
        S103_smiVENDORINFO vi;
        memset(&vi, 0, sizeof(vi));
        DWORD r5 = p_SnmpGetVendorInfo ? p_SnmpGetVendorInfo(&vi) : 0;
        S103_smiOID o1 = { 0, NULL }, o2 = { 0, NULL };
        DWORD r6 = p_SnmpStrToOid ? p_SnmpStrToOid((c % 3 == 0) ? "1.3.6.1.2.1" : ((c % 3 == 1) ? "1.3.6.1.4.1" : "bad.oid"), &o1) : 0;
        char obuf[64] = "";
        DWORD r7 = (r6 && p_SnmpOidToStr) ? p_SnmpOidToStr(&o1, sizeof(obuf), obuf) : 0;
        int32_t cres = 99;
        DWORD r8 = 0;
        if (r6 && p_SnmpOidCopy && p_SnmpOidCompare) {
            if (p_SnmpOidCopy(&o1, &o2)) {
                r8 = p_SnmpOidCompare(&o1, &o2, 0, &cres);
                if (p_SnmpFreeDescriptor) p_SnmpFreeDescriptor(0x06, &o2);
            }
        }
        if (r6 && p_SnmpFreeDescriptor) p_SnmpFreeDescriptor(0x06, &o1);
        snprintf(out, cap, "ws_m:%lu:%lu:%u:%lu:%lu:%u:%lu:%d:%lu:%lu:%s:%lu:%d",
                 H(r1), H(r2), tm, H(r3), H(r4), rm, H(r5), vi.vendorName[0] != 0, H(r6), H(r7), obuf[0] ? obuf : "-", H(r8), (int)cres);
        return;
    }
    case 6: { /* wsnmp32: Entity + Context */
        if (!D2.ws_sess || !p_SnmpStrToEntity || !p_SnmpStrToContext) { snprintf(out, cap, "nows"); return; }
        HANDLE ent = p_SnmpStrToEntity(D2.ws_sess, (a & 1) ? "127.0.0.1" : "invalid host!!");
        char ebuf[64] = "";
        DWORD re = (ent && p_SnmpEntityToStr) ? p_SnmpEntityToStr(ent, sizeof(ebuf), ebuf) : 0;
        if (ent && p_SnmpFreeEntity) p_SnmpFreeEntity(ent);
        BYTE comm[] = "public";
        S103_smiOCTETS co = { (b & 1) ? 6u : 0u, (b & 1) ? comm : NULL };
        HANDLE ctx = p_SnmpStrToContext(D2.ws_sess, &co);
        S103_smiOCTETS co2 = { 0, NULL };
        DWORD rc = (ctx && p_SnmpContextToStr) ? p_SnmpContextToStr(ctx, &co2) : 0;
        uint32_t clen = co2.len;
        if (co2.ptr && p_SnmpFreeDescriptor) p_SnmpFreeDescriptor(0x04, &co2);
        if (ctx && p_SnmpFreeContext) p_SnmpFreeContext(ctx);
        snprintf(out, cap, "ws_ec:%d:%lu:%s:%d:%lu:%u", ent != NULL, H(re), ebuf[0] ? ebuf : "-", ctx != NULL, H(rc), clen);
        return;
    }
    case 7: { /* wsnmp32: Vbl + Pdu lifecycle */
        if (!D2.ws_sess || !p_SnmpCreateVbl || !p_SnmpCreatePdu || !p_SnmpFreeVbl || !p_SnmpFreePdu) {
            snprintf(out, cap, "nows"); return;
        }
        uint32_t ids[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
        S103_smiOID oid = { 9, ids };
        S103_smiVALUE val;
        memset(&val, 0, sizeof(val));
        val.syntax = 0x02; /* SNMP_SYNTAX_INT */
        val.value.sNumber = (int32_t)(a % 1000);
        HANDLE vbl = p_SnmpCreateVbl(D2.ws_sess, &oid, &val);
        DWORD cnt1 = (vbl && p_SnmpCountVbl) ? p_SnmpCountVbl(vbl) : 0;
        val.value.sNumber = (int32_t)(b % 1000);
        DWORD rset = (vbl && p_SnmpSetVb) ? p_SnmpSetVb(vbl, 0, &oid, &val) : 0;
        DWORD cnt2 = (vbl && p_SnmpCountVbl) ? p_SnmpCountVbl(vbl) : 0;
        HANDLE vdup = (vbl && p_SnmpDuplicateVbl) ? p_SnmpDuplicateVbl(D2.ws_sess, vbl) : NULL;
        DWORD rdel = (vdup && p_SnmpDeleteVb) ? p_SnmpDeleteVb(vdup, 1) : 0;
        DWORD cnt3 = (vdup && p_SnmpCountVbl) ? p_SnmpCountVbl(vdup) : 0;
        HANDLE pdu = p_SnmpCreatePdu(D2.ws_sess, 0xA0 /* GET */, 42 + (int32_t)(c % 50), 0, 0, vbl);
        int32_t pt = 0, rid = 0, es = 0, ei = 0;
        HANDLE pvbl = NULL;
        DWORD rgp = (pdu && p_SnmpGetPduData) ? p_SnmpGetPduData(pdu, &pt, &rid, &es, &ei, &pvbl) : 0;
        if (pvbl) p_SnmpFreeVbl(pvbl);
        if (pdu) p_SnmpFreePdu(pdu);
        if (vdup) p_SnmpFreeVbl(vdup);
        if (vbl) p_SnmpFreeVbl(vbl);
        snprintf(out, cap, "ws_vp:%d:%lu:%lu:%lu:%lu:%lu:%d:%lu:%d:%d",
                 vbl != NULL, H(cnt1), H(rset), H(cnt2), H(rdel), H(cnt3), pdu != NULL, H(rgp), (int)pt, (int)rid);
        return;
    }
    case 8: { /* wsnmp32: SnmpEncodeMsg / SnmpDecodeMsg round-trip */
        if (!D2.ws_sess || !p_SnmpEncodeMsg || !p_SnmpDecodeMsg || !p_SnmpStrToEntity || !p_SnmpStrToContext ||
            !p_SnmpCreateVbl || !p_SnmpCreatePdu) {
            snprintf(out, cap, "nows"); return;
        }
        HANDLE e1 = p_SnmpStrToEntity(D2.ws_sess, "127.0.0.1");
        HANDLE e2 = p_SnmpStrToEntity(D2.ws_sess, "127.0.0.1");
        BYTE comm[] = "public";
        S103_smiOCTETS co = { 6, comm };
        HANDLE ctx = p_SnmpStrToContext(D2.ws_sess, &co);
        uint32_t ids[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
        S103_smiOID oid = { 9, ids };
        S103_smiVALUE val;
        memset(&val, 0, sizeof(val));
        val.syntax = 0x05; /* NULL */
        HANDLE vbl = p_SnmpCreateVbl(D2.ws_sess, &oid, &val);
        HANDLE pdu = p_SnmpCreatePdu(D2.ws_sess, (a & 1) ? 0xA0 : 0xA1, 100 + (int32_t)(b % 100), 0, 0, vbl);
        S103_smiOCTETS msg = { 0, NULL };
        DWORD renc = (e1 && e2 && ctx && pdu) ? p_SnmpEncodeMsg(D2.ws_sess, e1, e2, ctx, pdu, &msg) : 0;
        HANDLE de1 = NULL, de2 = NULL, dctx = NULL, dpdu = NULL;
        DWORD rdec = (renc && msg.ptr) ? p_SnmpDecodeMsg(D2.ws_sess, &de1, &de2, &dctx, &dpdu, &msg) : 0;
        int32_t pt = 0, rid = 0, es = 0, ei = 0;
        if (dpdu && p_SnmpGetPduData) p_SnmpGetPduData(dpdu, &pt, &rid, &es, &ei, NULL);
        if (de1 && p_SnmpFreeEntity) p_SnmpFreeEntity(de1);
        if (de2 && p_SnmpFreeEntity) p_SnmpFreeEntity(de2);
        if (dctx && p_SnmpFreeContext) p_SnmpFreeContext(dctx);
        if (dpdu && p_SnmpFreePdu) p_SnmpFreePdu(dpdu);
        if (msg.ptr && p_SnmpFreeDescriptor) p_SnmpFreeDescriptor(0x04, &msg);
        if (pdu && p_SnmpFreePdu) p_SnmpFreePdu(pdu);
        if (vbl && p_SnmpFreeVbl) p_SnmpFreeVbl(vbl);
        if (ctx && p_SnmpFreeContext) p_SnmpFreeContext(ctx);
        if (e2 && p_SnmpFreeEntity) p_SnmpFreeEntity(e2);
        if (e1 && p_SnmpFreeEntity) p_SnmpFreeEntity(e1);
        snprintf(out, cap, "ws_ed:%lu:%u:%lu:%d:%d", H(renc), msg.len, H(rdec), (int)pt, (int)rid);
        return;
    }
    case 9: { /* mgmtapi.dll + inetmib1.dll */
        int m_ok = (D2.m_mgmt != NULL);
        BOOL r1 = FALSE, r2 = FALSE;
        S103_AsnOid oid = { 0, NULL };
        LPSTR ostr = NULL;
        if (p_SnmpMgrStrToOid) {
            char tmp[32];
            strcpy(tmp, (a & 1) ? ".1.3.6.1.2.1.1.1" : "not_an_oid!!!");
            r1 = p_SnmpMgrStrToOid(tmp, &oid);
            if (r1 && p_SnmpMgrOidToStr) r2 = p_SnmpMgrOidToStr(&oid, &ostr);
            if (ostr && p_SnmpUtilMemFree) p_SnmpUtilMemFree(ostr);
            if (r1 && p_SnmpUtilOidFree) p_SnmpUtilOidFree(&oid);
        }
        int mib_q = -1;
        int32_t es = -1, ei = -1;
        if (D2.mib_inited && p_SnmpExtensionQuery && p_SnmpUtilOidCpy && p_SnmpUtilVarBindFree) {
            UINT ids[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
            S103_AsnOid src = { 9, ids };
            S103_SnmpVb vb;
            memset(&vb, 0, sizeof(vb));
            p_SnmpUtilOidCpy(&vb.name, &src);
            vb.value.asnType = 0x05;
            S103_SnmpVbl vbl = { &vb, 1 };
            mib_q = p_SnmpExtensionQuery((b & 1) ? 0xA0 : 0xA1, &vbl, &es, &ei) ? 1 : 0;
            p_SnmpUtilVarBindFree(&vb);
        }
        snprintf(out, cap, "mgmib:%d:%d:%d:%d:%d:%d", m_ok, r1 ? 1 : 0, r2 ? 1 : 0, mib_q, (int)es, (int)ei);
        return;
    }
    }
}

static void fuzz_s103_snmp_wsnmp_mgmt(void)
{
    int ok;
    memset(&D2, 0, sizeof(D2));
    GUARD_TRY
    D2.m_snmp  = LoadLibraryA("snmpapi.dll");
    D2.m_wsnmp = LoadLibraryA("wsnmp32.dll");
    D2.m_mgmt  = LoadLibraryA("mgmtapi.dll");
    D2.m_mib   = LoadLibraryA("inetmib1.dll");

    LOAD(D2.m_snmp, SnmpUtilMemAlloc);
    LOAD(D2.m_snmp, SnmpUtilMemReAlloc);
    LOAD(D2.m_snmp, SnmpUtilMemFree);
    LOAD(D2.m_snmp, SnmpUtilOidCpy);
    LOAD(D2.m_snmp, SnmpUtilOidAppend);
    LOAD(D2.m_snmp, SnmpUtilOidCmp);
    LOAD(D2.m_snmp, SnmpUtilOidNCmp);
    LOAD(D2.m_snmp, SnmpUtilOidFree);
    LOAD(D2.m_snmp, SnmpUtilOidToA);
    LOAD(D2.m_snmp, SnmpUtilIdsToA);
    LOAD(D2.m_snmp, SnmpUtilOctetsCpy);
    LOAD(D2.m_snmp, SnmpUtilOctetsCmp);
    LOAD(D2.m_snmp, SnmpUtilOctetsNCmp);
    LOAD(D2.m_snmp, SnmpUtilOctetsFree);
    LOAD(D2.m_snmp, SnmpUtilAsnAnyCpy);
    LOAD(D2.m_snmp, SnmpUtilAsnAnyFree);
    LOAD(D2.m_snmp, SnmpUtilVarBindCpy);
    LOAD(D2.m_snmp, SnmpUtilVarBindFree);
    LOAD(D2.m_snmp, SnmpUtilVarBindListCpy);
    LOAD(D2.m_snmp, SnmpUtilVarBindListFree);
    LOAD(D2.m_snmp, SnmpUtilAnsiToUnicode);
    LOAD(D2.m_snmp, SnmpUtilUnicodeToAnsi);
    LOAD(D2.m_snmp, SnmpSvcAddrIsIpx);
    LOAD(D2.m_snmp, SnmpSvcAddrToSocket);

    LOAD(D2.m_wsnmp, SnmpStartup);
    LOAD(D2.m_wsnmp, SnmpCleanup);
    LOAD(D2.m_wsnmp, SnmpCreateSession);
    LOAD(D2.m_wsnmp, SnmpClose);
    LOAD(D2.m_wsnmp, SnmpGetTranslateMode);
    LOAD(D2.m_wsnmp, SnmpSetTranslateMode);
    LOAD(D2.m_wsnmp, SnmpGetRetransmitMode);
    LOAD(D2.m_wsnmp, SnmpSetRetransmitMode);
    LOAD(D2.m_wsnmp, SnmpGetVendorInfo);
    LOAD(D2.m_wsnmp, SnmpGetLastError);
    LOAD(D2.m_wsnmp, SnmpStrToOid);
    LOAD(D2.m_wsnmp, SnmpOidToStr);
    LOAD(D2.m_wsnmp, SnmpOidCompare);
    LOAD(D2.m_wsnmp, SnmpOidCopy);
    LOAD(D2.m_wsnmp, SnmpFreeDescriptor);
    LOAD(D2.m_wsnmp, SnmpStrToEntity);
    LOAD(D2.m_wsnmp, SnmpEntityToStr);
    LOAD(D2.m_wsnmp, SnmpFreeEntity);
    LOAD(D2.m_wsnmp, SnmpStrToContext);
    LOAD(D2.m_wsnmp, SnmpContextToStr);
    LOAD(D2.m_wsnmp, SnmpFreeContext);
    LOAD(D2.m_wsnmp, SnmpCreateVbl);
    LOAD(D2.m_wsnmp, SnmpDuplicateVbl);
    LOAD(D2.m_wsnmp, SnmpCountVbl);
    LOAD(D2.m_wsnmp, SnmpGetVb);
    LOAD(D2.m_wsnmp, SnmpSetVb);
    LOAD(D2.m_wsnmp, SnmpDeleteVb);
    LOAD(D2.m_wsnmp, SnmpFreeVbl);
    LOAD(D2.m_wsnmp, SnmpCreatePdu);
    LOAD(D2.m_wsnmp, SnmpGetPduData);
    LOAD(D2.m_wsnmp, SnmpSetPduData);
    LOAD(D2.m_wsnmp, SnmpDuplicatePdu);
    LOAD(D2.m_wsnmp, SnmpFreePdu);
    LOAD(D2.m_wsnmp, SnmpEncodeMsg);
    LOAD(D2.m_wsnmp, SnmpDecodeMsg);

    LOAD(D2.m_mgmt, SnmpMgrStrToOid);
    LOAD(D2.m_mgmt, SnmpMgrOidToStr);

    LOAD(D2.m_mib, SnmpExtensionInit);
    LOAD(D2.m_mib, SnmpExtensionQuery);

    if (p_SnmpStartup) {
        uint32_t maj = 0, min = 0, lvl = 0, tm = 0, rm = 0;
        if (p_SnmpStartup(&maj, &min, &lvl, &tm, &rm)) {
            D2.wsnmp_started = 1;
            if (p_SnmpCreateSession)
                D2.ws_sess = p_SnmpCreateSession(NULL, 0, (void *)s103_wsnmp_cb, NULL);
        }
    }
    if (p_SnmpExtensionInit) {
        HANDLE hTrap = NULL;
        S103_AsnOid region = { 0, NULL };
        if (p_SnmpExtensionInit(1000, &hTrap, &region))
            D2.mib_inited = 1;
    }
    GUARD_END

    ok = (D2.m_snmp || D2.m_wsnmp || D2.m_mgmt || D2.m_mib);
    run_domain("s103_snmp_wsnmp_mgmt", 0x1030202ULL, 10, ok, "nodll", d2_step);

    GUARD_TRY
    if (D2.ws_sess && p_SnmpClose) p_SnmpClose(D2.ws_sess);
    if (D2.wsnmp_started && p_SnmpCleanup) p_SnmpCleanup();
    GUARD_END
}

/* ============================================================================
 * DOMAIN 3: fuzz.s103_tapi_odbc (200 steps)
 * tapi32.dll + odbc32.dll + odbccp32.dll (NO modal UIs!)
 * ============================================================================ */

typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwOptions;
    union { HANDLE hEvent; HANDLE hCompletionPort; } Handles;
    DWORD dwCompletionKey;
} S103_TAPI_INITEX;

typedef struct {
    DWORD dwExtensionID0, dwExtensionID1, dwExtensionID2, dwExtensionID3;
} S103_LINEEXTID;

_Static_assert(sizeof(S103_TAPI_INITEX) == (sizeof(void *) == 8 ? 32 : 24) || sizeof(S103_TAPI_INITEX) == 28, "TAPI initex");

static struct {
    HMODULE m_tapi;
    HMODULE m_odbc;
    HMODULE m_odbccp;
    HANDLE  hLineApp;
    DWORD   nLineDevs;
    DWORD   lineApiVer;
    HANDLE  hPhoneApp;
    DWORD   nPhoneDevs;
    void   *henv;
} D3;

/* tapi32.dll */
static LONG (WINAPI *p_lineInitializeExW)(HANDLE *, HINSTANCE, void *, LPCWSTR, LPDWORD, LPDWORD, void *);
static LONG (WINAPI *p_lineInitializeExA)(HANDLE *, HINSTANCE, void *, LPCSTR, LPDWORD, LPDWORD, void *);
static LONG (WINAPI *p_lineShutdown)(HANDLE);
static LONG (WINAPI *p_lineNegotiateAPIVersion)(HANDLE, DWORD, DWORD, DWORD, LPDWORD, S103_LINEEXTID *);
static LONG (WINAPI *p_lineGetDevCapsW)(HANDLE, DWORD, DWORD, DWORD, void *);
static LONG (WINAPI *p_lineGetDevCapsA)(HANDLE, DWORD, DWORD, DWORD, void *);
static LONG (WINAPI *p_lineTranslateAddressW)(HANDLE, DWORD, DWORD, LPCWSTR, DWORD, DWORD, void *);
static LONG (WINAPI *p_lineTranslateAddressA)(HANDLE, DWORD, DWORD, LPCSTR, DWORD, DWORD, void *);
static LONG (WINAPI *p_lineGetCountryW)(DWORD, DWORD, void *);
static LONG (WINAPI *p_lineGetCountryA)(DWORD, DWORD, void *);
static LONG (WINAPI *p_phoneInitializeExW)(HANDLE *, HINSTANCE, void *, LPCWSTR, LPDWORD, LPDWORD, void *);
static LONG (WINAPI *p_phoneShutdown)(HANDLE);
static LONG (WINAPI *p_tapiRequestMakeCallW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
static LONG (WINAPI *p_tapiRequestMakeCallA)(LPCSTR, LPCSTR, LPCSTR, LPCSTR);
static LONG (WINAPI *p_tapiGetLocationInfoW)(LPWSTR, LPWSTR);
static LONG (WINAPI *p_tapiGetLocationInfoA)(LPSTR, LPSTR);

/* odbc32.dll */
static short (WINAPI *p_SQLAllocHandle)(short, void *, void **);
static short (WINAPI *p_SQLFreeHandle)(short, void *);
static short (WINAPI *p_SQLSetEnvAttr)(void *, int32_t, void *, int32_t);
static short (WINAPI *p_SQLGetEnvAttr)(void *, int32_t, void *, int32_t, int32_t *);
static short (WINAPI *p_SQLDriversW)(void *, uint16_t, WCHAR *, short, short *, WCHAR *, short, short *);
static short (WINAPI *p_SQLDriversA)(void *, uint16_t, char *, short, short *, char *, short, short *);
static short (WINAPI *p_SQLDataSourcesW)(void *, uint16_t, WCHAR *, short, short *, WCHAR *, short, short *);
static short (WINAPI *p_SQLDataSourcesA)(void *, uint16_t, char *, short, short *, char *, short, short *);
static short (WINAPI *p_SQLGetDiagRecW)(short, void *, short, WCHAR *, int32_t *, WCHAR *, short, short *);
static short (WINAPI *p_SQLGetDiagRecA)(short, void *, short, char *, int32_t *, char *, short, short *);
static short (WINAPI *p_SQLConnectW)(void *, WCHAR *, short, WCHAR *, short, WCHAR *, short);

/* odbccp32.dll */
static BOOL  (WINAPI *p_SQLValidDSNW)(LPCWSTR);
static BOOL  (WINAPI *p_SQLValidDSN)(LPCSTR);
static short (WINAPI *p_SQLInstallerErrorW)(WORD, DWORD *, LPWSTR, WORD, WORD *);
static short (WINAPI *p_SQLInstallerError)(WORD, DWORD *, LPSTR, WORD, WORD *);
static int   (WINAPI *p_SQLGetPrivateProfileStringW)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, int, LPCWSTR);
static int   (WINAPI *p_SQLGetPrivateProfileString)(LPCSTR, LPCSTR, LPCSTR, LPSTR, int, LPCSTR);
static BOOL  (WINAPI *p_SQLGetConfigMode)(uint16_t *);
static BOOL  (WINAPI *p_SQLGetInstalledDriversW)(LPWSTR, WORD, WORD *);

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* TAPI lineInitializeExW / Shutdown / invalid params */
        if (!p_lineInitializeExW || !p_lineShutdown) { snprintf(out, cap, "noexport"); return; }
        BYTE px[32];
        memset(px, 0, sizeof(px));
        DWORD sz = (DWORD)(sizeof(void *) == 8 ? 28u : 24u);
        ((DWORD *)px)[0] = (a % 4 == 0) ? 4u : sz;
        ((DWORD *)px)[3] = 2u; /* LINEINITIALIZEEXOPTION_USEEVENT */
        HANDLE h = NULL;
        DWORD ndev = 0, ver = (b & 1) ? 0x00020002u : 0x00030000u;
        LONG r1 = p_lineInitializeExW((c % 5 == 0) ? NULL : &h, GetModuleHandleW(NULL), NULL, L"Titania103", &ndev, &ver, px);
        LONG r2 = (r1 == 0 && h) ? p_lineShutdown(h) : p_lineShutdown(NULL);
        snprintf(out, cap, "t_init:%08lX:%d:%08lX", H(r1), ndev > 0, H(r2));
        return;
    }
    case 1: { /* lineNegotiateAPIVersion + lineGetDevCapsW/A */
        if (!p_lineNegotiateAPIVersion || !p_lineGetDevCapsW) { snprintf(out, cap, "noexport"); return; }
        HANDLE h = (a % 3 == 0) ? NULL : D3.hLineApp;
        DWORD dev = (b & 1) ? 9999u : 0u;
        DWORD neg = 0;
        S103_LINEEXTID ext;
        memset(&ext, 0, sizeof(ext));
        LONG r1 = p_lineNegotiateAPIVersion(h, dev, 0x00010004u, 0x00020002u, &neg, &ext);
        BYTE caps[512];
        memset(caps, 0, sizeof(caps));
        ((DWORD *)caps)[0] = (c % 3 == 0) ? 8u : (DWORD)sizeof(caps);
        LONG r2 = p_lineGetDevCapsW(h, dev, 0x00020000u, 0, caps);
        LONG r3 = p_lineGetDevCapsA ? p_lineGetDevCapsA(h, dev, 0x00020000u, 0, caps) : -1;
        snprintf(out, cap, "t_caps:%08lX:%08lX:%08lX", H(r1), H(r2), H(r3));
        return;
    }
    case 2: { /* lineTranslateAddressW/A + lineGetCountryW/A */
        BYTE buf[512];
        memset(buf, 0, sizeof(buf));
        ((DWORD *)buf)[0] = (a % 3 == 0) ? 8u : (DWORD)sizeof(buf);
        LONG r1 = p_lineTranslateAddressW ? p_lineTranslateAddressW((b & 1) ? NULL : D3.hLineApp, 0, 0x00020000u, L"+1 (425) 555-0100", 0, 0, buf) : -1;
        BYTE cbuf[256];
        memset(cbuf, 0, sizeof(cbuf));
        ((DWORD *)cbuf)[0] = (c % 3 == 0) ? 8u : (DWORD)sizeof(cbuf);
        DWORD cid = (a % 4 == 0) ? 1u : ((a % 4 == 1) ? 0u : 999999u);
        LONG r2 = p_lineGetCountryW ? p_lineGetCountryW(cid, 0x00020000u, cbuf) : -1;
        LONG r3 = p_lineGetCountryA ? p_lineGetCountryA(cid, 0x00020000u, cbuf) : -1;
        snprintf(out, cap, "t_trc:%08lX:%08lX:%08lX", H(r1), H(r2), H(r3));
        return;
    }
    case 3: { /* phoneInitializeExW/Shutdown + tapiRequestMakeCall invalid args + tapiGetLocationInfo */
        cbt_arm();
        BYTE px[32];
        memset(px, 0, sizeof(px));
        DWORD sz = (DWORD)(sizeof(void *) == 8 ? 28u : 24u);
        ((DWORD *)px)[0] = (a % 4 == 0) ? 4u : sz;
        ((DWORD *)px)[3] = 2u; /* PHONEINITIALIZEEXOPTION_USEEVENT */
        HANDLE ph = NULL;
        DWORD nd = 0, ver = 0x00020002u;
        LONG r1 = p_phoneInitializeExW ? p_phoneInitializeExW(&ph, GetModuleHandleW(NULL), NULL, L"Titania103", &nd, &ver, px) : -1;
        LONG r2 = (r1 == 0 && ph && p_phoneShutdown) ? p_phoneShutdown(ph) : (p_phoneShutdown ? p_phoneShutdown(NULL) : -1);
        /* Strictly NULL / empty dest address: never dials or shows UI */
        LONG r3 = p_tapiRequestMakeCallW ? p_tapiRequestMakeCallW((b & 1) ? NULL : L"", NULL, NULL, NULL) : -1;
        LONG r4 = p_tapiRequestMakeCallA ? p_tapiRequestMakeCallA((b & 1) ? NULL : "", NULL, NULL, NULL) : -1;
        WCHAR cc[32] = L"", city[32] = L"";
        LONG r5 = p_tapiGetLocationInfoW ? p_tapiGetLocationInfoW((c % 4 == 0) ? NULL : cc, (c % 4 == 1) ? NULL : city) : -1;
        snprintf(out, cap, "t_ph:%08lX:%08lX:%08lX:%08lX:%08lX:%d", H(r1), H(r2), H(r3), H(r4), H(r5), cc[0] != 0);
        return;
    }
    case 4: { /* ODBC SQLAllocHandle / SQLFreeHandle / SQLSetEnvAttr / SQLGetEnvAttr */
        if (!p_SQLAllocHandle || !p_SQLFreeHandle || !p_SQLSetEnvAttr || !p_SQLGetEnvAttr) { snprintf(out, cap, "noexport"); return; }
        void *he = NULL, *hd = NULL;
        short r1 = p_SQLAllocHandle(1 /* SQL_HANDLE_ENV */, NULL, &he);
        short r2 = p_SQLSetEnvAttr(he, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)((a & 1) ? 3u : 2u), 0);
        int32_t outv = 0, outlen = 0;
        short r3 = p_SQLGetEnvAttr(he, 200, &outv, sizeof(outv), &outlen);
        short r4 = p_SQLAllocHandle(2 /* SQL_HANDLE_DBC */, he, &hd);
        short r5 = p_SQLSetEnvAttr(he, 99999, (void *)(uintptr_t)1, 0); /* invalid attr */
        short r6 = hd ? p_SQLFreeHandle(2, hd) : -99;
        short r7 = he ? p_SQLFreeHandle(1, he) : -99;
        short r8 = p_SQLAllocHandle(99, NULL, &he); /* invalid type */
        snprintf(out, cap, "o_env:%d:%d:%d:%d:%d:%d:%d:%d:%d", r1, r2, r3, (int)outv, r4, r5, r6, r7, r8);
        return;
    }
    case 5: { /* ODBC SQLDriversW / A */
        if (!D3.henv || !p_SQLDriversW || !p_SQLDriversA) { snprintf(out, cap, "noodbc"); return; }
        WCHAR dw[256] = L"", aw[256] = L"";
        char  da[256] = "", aa[256] = "";
        short dlw = 0, alw = 0, dla = 0, ala = 0;
        uint16_t dir = (a % 3 == 0) ? 2u /* SQL_FETCH_FIRST */ : ((a % 3 == 1) ? 1u /* SQL_FETCH_NEXT */ : 99u);
        short bufsz = (b % 3 == 0) ? 4 : 256;
        short rw = p_SQLDriversW(D3.henv, dir, dw, bufsz, &dlw, aw, bufsz, &alw);
        short ra = p_SQLDriversA(D3.henv, dir, da, bufsz, &dla, aa, bufsz, &ala);
        snprintf(out, cap, "o_drv:%u:%d:%d:%d:%d:%d", (unsigned)dir, rw, dlw > 0, ra, dla > 0, (int)bufsz);
        return;
    }
    case 6: { /* ODBC SQLDataSourcesW / A */
        if (!D3.henv || !p_SQLDataSourcesW || !p_SQLDataSourcesA) { snprintf(out, cap, "noodbc"); return; }
        WCHAR sw[128] = L"", dw[128] = L"";
        char  sa[128] = "", da[128] = "";
        short slw = 0, dlw = 0, sla = 0, dla = 0;
        static const uint16_t dirs[] = { 2, 31, 32, 99 }; /* FIRST, FIRST_USER, FIRST_SYSTEM, bogus */
        uint16_t dir = dirs[a % 4];
        short rw = p_SQLDataSourcesW(D3.henv, dir, sw, 128, &slw, dw, 128, &dlw);
        short ra = p_SQLDataSourcesA(D3.henv, dir, sa, 128, &sla, da, 128, &dla);
        snprintf(out, cap, "o_dsn:%u:%d:%d:%d:%d", (unsigned)dir, rw, rw == 0 || rw == 100, ra, ra == 0 || ra == 100);
        return;
    }
    case 7: { /* ODBC SQLConnectW nonexistent DSN + SQLGetDiagRecW / A */
        if (!D3.henv || !p_SQLAllocHandle || !p_SQLConnectW || !p_SQLGetDiagRecW) { snprintf(out, cap, "noodbc"); return; }
        void *hdbc = NULL;
        short r0 = p_SQLAllocHandle(2, D3.henv, &hdbc);
        short rc = -99, rd = -99, rda = -99;
        WCHAR stw[16] = L"", msgw[128] = L"";
        char  sta[16] = "", msga[128] = "";
        int32_t nat = 0;
        short tlen = 0;
        if (r0 == 0 && hdbc) {
            rc = p_SQLConnectW(hdbc, L"TitaniaNoSuchDsn_103", -3 /* SQL_NTS */, L"", -3, L"", -3);
            rd = p_SQLGetDiagRecW(2, hdbc, 1, stw, &nat, msgw, 128, &tlen);
            if (p_SQLGetDiagRecA) rda = p_SQLGetDiagRecA(2, hdbc, 1, sta, &nat, msga, 128, &tlen);
            p_SQLFreeHandle(2, hdbc);
        }
        snprintf(out, cap, "o_conn:%d:%d:%d:%s:%d", r0, rc, rd, sta[0] ? sta : "-", rda);
        return;
    }
    case 8: { /* odbccp32: SQLValidDSNW / A + SQLInstallerErrorW / A */
        if (!p_SQLValidDSNW || !p_SQLValidDSN) { snprintf(out, cap, "noexport"); return; }
        static const WCHAR *wdsns[] = {
            L"ValidDSN1", L"", L"bad[dsn", L"bad]dsn", L"bad;dsn", L"bad?dsn", L"bad*dsn",
            L"ThisDsnNameIsWayTooLongOverThirtyTwoChars", NULL
        };
        static const char *adsns[] = {
            "ValidDSN1", "", "bad[dsn", "bad]dsn", "bad;dsn", "bad?dsn", "bad*dsn",
            "ThisDsnNameIsWayTooLongOverThirtyTwoChars", NULL
        };
        DWORD idx = a % 9;
        BOOL rw = p_SQLValidDSNW(wdsns[idx]);
        BOOL ra = p_SQLValidDSN(adsns[idx]);
        DWORD ec = 0;
        WORD ml = 0;
        WCHAR eb[128] = L"";
        short ri = p_SQLInstallerErrorW ? p_SQLInstallerErrorW((WORD)(b % 3), &ec, eb, 128, &ml) : -99;
        snprintf(out, cap, "ocp_v:%lu:%d:%d:%d:%lu", H(idx), rw ? 1 : 0, ra ? 1 : 0, ri, H(ec));
        return;
    }
    case 9: { /* odbccp32: SQLGetPrivateProfileStringW/A + SQLGetConfigMode + SQLGetInstalledDriversW */
        WCHAR iniw[MAX_PATH + 32];
        char  inia[MAX_PATH + 32];
        _snwprintf(iniw, MAX_PATH + 32, L"%stit_no_103.ini", g_tmp);
        snprintf(inia, sizeof(inia), "%stit_no_103.ini", g_tmpA);
        WCHAR bw[64] = L"";
        char  ba[64] = "";
        int rw = p_SQLGetPrivateProfileStringW ? p_SQLGetPrivateProfileStringW(L"Sec", L"Key", L"DefVal", bw, 64, iniw) : -1;
        int ra = p_SQLGetPrivateProfileString  ? p_SQLGetPrivateProfileString("Sec", "Key", "DefVal", ba, 64, inia) : -1;
        uint16_t mode = 0xFFFFu;
        BOOL rm = p_SQLGetConfigMode ? p_SQLGetConfigMode(&mode) : -1;
        WCHAR drv[512] = L"";
        WORD dlen = 0;
        BOOL rd = p_SQLGetInstalledDriversW ? p_SQLGetInstalledDriversW(drv, (a & 1) ? 4 : 512, &dlen) : -1;
        snprintf(out, cap, "ocp_p:%d:%d:%s:%d:%u:%d:%d", rw, ra, ba[0] ? ba : "-", rm ? 1 : 0, (unsigned)mode, rd ? 1 : 0, dlen > 0);
        return;
    }
    }
}

static void fuzz_s103_tapi_odbc(void)
{
    int ok;
    memset(&D3, 0, sizeof(D3));
    GUARD_TRY
    D3.m_tapi   = LoadLibraryA("tapi32.dll");
    D3.m_odbc   = LoadLibraryA("odbc32.dll");
    D3.m_odbccp = LoadLibraryA("odbccp32.dll");

    LOAD(D3.m_tapi, lineInitializeExW);
    LOAD(D3.m_tapi, lineInitializeExA);
    LOAD(D3.m_tapi, lineShutdown);
    LOAD(D3.m_tapi, lineNegotiateAPIVersion);
    LOAD(D3.m_tapi, lineGetDevCapsW);
    LOAD(D3.m_tapi, lineGetDevCapsA);
    LOAD(D3.m_tapi, lineTranslateAddressW);
    LOAD(D3.m_tapi, lineTranslateAddressA);
    LOAD(D3.m_tapi, lineGetCountryW);
    LOAD(D3.m_tapi, lineGetCountryA);
    LOAD(D3.m_tapi, phoneInitializeExW);
    LOAD(D3.m_tapi, phoneShutdown);
    LOAD(D3.m_tapi, tapiRequestMakeCallW);
    LOAD(D3.m_tapi, tapiRequestMakeCallA);
    LOAD(D3.m_tapi, tapiGetLocationInfoW);
    LOAD(D3.m_tapi, tapiGetLocationInfoA);

    LOAD(D3.m_odbc, SQLAllocHandle);
    LOAD(D3.m_odbc, SQLFreeHandle);
    LOAD(D3.m_odbc, SQLSetEnvAttr);
    LOAD(D3.m_odbc, SQLGetEnvAttr);
    LOAD(D3.m_odbc, SQLDriversW);
    LOAD(D3.m_odbc, SQLDriversA);
    LOAD(D3.m_odbc, SQLDataSourcesW);
    LOAD(D3.m_odbc, SQLDataSourcesA);
    LOAD(D3.m_odbc, SQLGetDiagRecW);
    LOAD(D3.m_odbc, SQLGetDiagRecA);
    LOAD(D3.m_odbc, SQLConnectW);

    LOAD(D3.m_odbccp, SQLValidDSNW);
    LOAD(D3.m_odbccp, SQLValidDSN);
    LOAD(D3.m_odbccp, SQLInstallerErrorW);
    LOAD(D3.m_odbccp, SQLInstallerError);
    LOAD(D3.m_odbccp, SQLGetPrivateProfileStringW);
    LOAD(D3.m_odbccp, SQLGetPrivateProfileString);
    LOAD(D3.m_odbccp, SQLGetConfigMode);
    LOAD(D3.m_odbccp, SQLGetInstalledDriversW);

    if (p_lineInitializeExW) {
        BYTE px[32];
        memset(px, 0, sizeof(px));
        ((DWORD *)px)[0] = (DWORD)(sizeof(void *) == 8 ? 28u : 24u);
        ((DWORD *)px)[3] = 2u; /* USEEVENT */
        D3.lineApiVer = 0x00020002u;
        if (p_lineInitializeExW(&D3.hLineApp, GetModuleHandleW(NULL), NULL, L"Titania103Main", &D3.nLineDevs, &D3.lineApiVer, px) != 0)
            D3.hLineApp = NULL;
    }
    if (p_SQLAllocHandle && p_SQLSetEnvAttr) {
        if (p_SQLAllocHandle(1, NULL, &D3.henv) == 0 && D3.henv)
            p_SQLSetEnvAttr(D3.henv, 200, (void *)(uintptr_t)3u, 0);
    }
    GUARD_END

    ok = (D3.m_tapi || D3.m_odbc || D3.m_odbccp);
    run_domain("s103_tapi_odbc", 0x1030303ULL, 10, ok, "nodll", d3_step);

    GUARD_TRY
    if (D3.henv && p_SQLFreeHandle) p_SQLFreeHandle(1, D3.henv);
    if (D3.hLineApp && p_lineShutdown) p_lineShutdown(D3.hLineApp);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 4: fuzz.s103_clus_traffic_ndf (200 steps)
 * clusapi.dll, traffic.dll, ndfapi.dll, msports.dll, wsdapi.dll
 * ============================================================================ */

typedef struct {
    void *ClNotifyHandler;
    void *ClAddFlowCompleteHandler;
    void *ClModifyFlowCompleteHandler;
    void *ClDeleteFlowCompleteHandler;
} S103_TCI_FUNCS;

static void WINAPI s103_tc_notify(HANDLE a, HANDLE b, ULONG c, HANDLE d, ULONG e, PVOID f)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
}

typedef struct S103_WSDXML_NS {
    LPCWSTR Uri;
    LPCWSTR PreferredPrefix;
    void   *Names;
    WORD    NamesCount;
    WORD    Encoding;
} S103_WSDXML_NS;

typedef struct S103_WSDXML_NAME {
    S103_WSDXML_NS *Space;
    LPWSTR          LocalName;
} S103_WSDXML_NAME;

static struct {
    HMODULE m_clus;
    HMODULE m_tc;
    HMODULE m_ndf;
    HMODULE m_msp;
    HMODULE m_wsd;
} D4;

/* clusapi.dll */
static DWORD  (WINAPI *p_GetNodeClusterState)(LPCWSTR, LPDWORD);
static HANDLE (WINAPI *p_OpenCluster)(LPCWSTR);
static BOOL   (WINAPI *p_CloseCluster)(HANDLE);
static HANDLE (WINAPI *p_ClusterOpenEnum)(HANDLE, DWORD);
static DWORD  (WINAPI *p_ClusterCloseEnum)(HANDLE);
static HANDLE (WINAPI *p_CreateClusterNotifyPort)(HANDLE, HANDLE, DWORD, DWORD_PTR);
static BOOL   (WINAPI *p_CloseClusterNotifyPort)(HANDLE);

/* traffic.dll */
static ULONG  (WINAPI *p_TcRegisterClient)(ULONG, HANDLE, S103_TCI_FUNCS *, HANDLE *);
static ULONG  (WINAPI *p_TcDeregisterClient)(HANDLE);
static ULONG  (WINAPI *p_TcEnumerateInterfaces)(HANDLE, ULONG *, void *);
static ULONG  (WINAPI *p_TcOpenInterfaceW)(LPWSTR, HANDLE, HANDLE, HANDLE *);
static ULONG  (WINAPI *p_TcCloseInterface)(HANDLE);
static ULONG  (WINAPI *p_TcAddFlow)(HANDLE, HANDLE, ULONG, void *, HANDLE *);

/* ndfapi.dll */
static HRESULT (WINAPI *p_NdfCreateConnectivityIncident)(void **);
static HRESULT (WINAPI *p_NdfCreateDNSIncident)(LPCWSTR, WORD, void **);
static HRESULT (WINAPI *p_NdfCreateWebIncident)(LPCWSTR, void **);
static HRESULT (WINAPI *p_NdfCreateSharingIncident)(LPCWSTR, void **);
static HRESULT (WINAPI *p_NdfCreateIncident)(LPCWSTR, ULONG, void *, void **);
static HRESULT (WINAPI *p_NdfCloseIncident)(void *);

/* msports.dll */
static LONG   (WINAPI *p_ComDBOpen)(HANDLE *);
static LONG   (WINAPI *p_ComDBClose)(HANDLE);
static LONG   (WINAPI *p_ComDBGetCurrentPortUsage)(HANDLE, BYTE *, DWORD, ULONG, LPDWORD);

/* wsdapi.dll */
static void   *(WINAPI *p_WSDAllocateLinkedMemory)(void *, size_t);
static void    (WINAPI *p_WSDAttachLinkedMemory)(void *, void *);
static void    (WINAPI *p_WSDDetachLinkedMemory)(void *);
static void    (WINAPI *p_WSDFreeLinkedMemory)(void *);
static HRESULT (WINAPI *p_WSDXMLCreateContext)(void **);
static HRESULT (WINAPI *p_WSDXMLGetNameFromBuiltinNamespace)(LPCWSTR, LPCWSTR, S103_WSDXML_NAME **);
static HRESULT (WINAPI *p_WSDXMLBuildAnyForSingleElement)(S103_WSDXML_NAME *, LPCWSTR, void **);
static HRESULT (WINAPI *p_WSDXMLAddChild)(void *, void *);
static HRESULT (WINAPI *p_WSDXMLAddSibling)(void *, void *);
static HRESULT (WINAPI *p_WSDXMLCleanupElement)(void *);
static HRESULT (WINAPI *p_WSDCreateUdpAddress)(void **);
static HRESULT (WINAPI *p_WSDCreateUdpMessageParameters)(void **);
static HRESULT (WINAPI *p_WSDCreateHttpAddress)(void **);
static HRESULT (WINAPI *p_WSDCreateHttpMessageParameters)(void **);
static HRESULT (WINAPI *p_WSDUriEncode)(LPCWSTR, DWORD, LPWSTR *, DWORD *);
static HRESULT (WINAPI *p_WSDUriDecode)(LPCWSTR, DWORD, LPWSTR *, DWORD *);
static HRESULT (WINAPI *p_WSDCompareEndpoints)(const void *, const void *);

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* clusapi.dll local standalone paths (zero remote hostnames!) */
        if (!p_GetNodeClusterState || !p_OpenCluster) { snprintf(out, cap, "noexport"); return; }
        DWORD st = 0xFFFFFFFFu;
        DWORD r1 = p_GetNodeClusterState(NULL, (a % 5 == 0) ? NULL : &st);
        SetLastError(0);
        HANDLE hc = p_OpenCluster(NULL);
        DWORD e_oc = GetLastError();
        if (hc && p_CloseCluster) p_CloseCluster(hc);
        BOOL r_cc = p_CloseCluster ? p_CloseCluster(NULL) : -1;
        snprintf(out, cap, "cl_loc:%lu:%lu:%d:%lu:%d", H(r1), H(st), hc != NULL, H(e_oc), r_cc ? 1 : 0);
        return;
    }
    case 1: { /* clusapi.dll enum & notify port validation */
        if (!p_ClusterOpenEnum || !p_CreateClusterNotifyPort) { snprintf(out, cap, "noexport"); return; }
        SetLastError(0);
        HANDLE he = p_ClusterOpenEnum(NULL, (a & 1) ? 1u : 0xFFFFFFFFu);
        DWORD e1 = GetLastError();
        DWORD r2 = p_ClusterCloseEnum ? p_ClusterCloseEnum(NULL) : 0xFFFFFFFFu;
        SetLastError(0);
        HANDLE hn = p_CreateClusterNotifyPort((HANDLE)(uintptr_t)-1, NULL, 0, 0);
        DWORD e2 = GetLastError();
        if (hn && p_CloseClusterNotifyPort) p_CloseClusterNotifyPort(hn);
        BOOL r3 = p_CloseClusterNotifyPort ? p_CloseClusterNotifyPort(NULL) : -1;
        snprintf(out, cap, "cl_en:%d:%lu:%lu:%d:%lu:%d", he != NULL, H(e1), H(r2), hn != NULL, H(e2), r3 ? 1 : 0);
        return;
    }
    case 2: { /* traffic.dll TcRegisterClient / TcEnumerateInterfaces / TcDeregisterClient */
        if (!p_TcRegisterClient || !p_TcDeregisterClient) { snprintf(out, cap, "noexport"); return; }
        S103_TCI_FUNCS fl;
        memset(&fl, 0, sizeof(fl));
        fl.ClNotifyHandler = (void *)s103_tc_notify;
        HANDLE hcl = NULL;
        ULONG ver = (a % 3 == 0) ? 2u /* CURRENT_TCI_VERSION */ : ((a % 3 == 1) ? 0u : 0x99u);
        ULONG r1 = p_TcRegisterClient(ver, NULL, (b % 5 == 0) ? NULL : &fl, (c % 5 == 0) ? NULL : &hcl);
        ULONG bsz = 0;
        ULONG r2 = (hcl && p_TcEnumerateInterfaces) ? p_TcEnumerateInterfaces(hcl, &bsz, NULL) : 0xFFFFFFFFu;
        ULONG r3 = hcl ? p_TcDeregisterClient(hcl) : p_TcDeregisterClient(NULL);
        snprintf(out, cap, "tc_reg:%lu:%lu:%d:%lu:%d:%lu", H(ver), H(r1), hcl != NULL, H(r2), bsz > 0, H(r3));
        return;
    }
    case 3: { /* traffic.dll TcOpenInterfaceW / TcAddFlow / TcCloseInterface invalid args */
        if (!p_TcOpenInterfaceW || !p_TcCloseInterface || !p_TcAddFlow) { snprintf(out, cap, "noexport"); return; }
        HANDLE hif = NULL, hfl = NULL;
        ULONG r1 = p_TcOpenInterfaceW((a & 1) ? L"NoSuchIf103" : NULL, NULL, NULL, &hif);
        ULONG r2 = p_TcAddFlow(NULL, NULL, 0, NULL, &hfl);
        ULONG r3 = p_TcCloseInterface(NULL);
        snprintf(out, cap, "tc_inv:%lu:%lu:%lu", H(r1), H(r2), H(r3));
        return;
    }
    case 4: { /* ndfapi.dll NdfCreate*Incident + immediate NdfCloseIncident (NO UI!) */
        if (!p_NdfCloseIncident) { snprintf(out, cap, "noexport"); return; }
        void *h = NULL;
        HRESULT hr = E_NOTIMPL;
        switch (a % 5) {
        case 0: hr = p_NdfCreateConnectivityIncident ? p_NdfCreateConnectivityIncident((b % 4 == 0) ? NULL : &h) : E_NOTIMPL; break;
        case 1: hr = p_NdfCreateDNSIncident ? p_NdfCreateDNSIncident((b & 1) ? L"invalid..host" : NULL, 1, &h) : E_NOTIMPL; break;
        case 2: hr = p_NdfCreateWebIncident ? p_NdfCreateWebIncident((b & 1) ? L"http://127.0.0.1/" : NULL, &h) : E_NOTIMPL; break;
        case 3: hr = p_NdfCreateSharingIncident ? p_NdfCreateSharingIncident((b & 1) ? L"" : NULL, &h) : E_NOTIMPL; break;
        default: hr = p_NdfCreateIncident ? p_NdfCreateIncident((b & 1) ? L"NoSuchHelper103" : NULL, 0, NULL, &h) : E_NOTIMPL; break;
        }
        HRESULT hr2 = h ? p_NdfCloseIncident(h) : p_NdfCloseIncident(NULL);
        snprintf(out, cap, "ndf:%u:%08lX:%d:%08lX", a % 5, H(hr), h != NULL, H(hr2));
        return;
    }
    case 5: { /* msports.dll ComDBOpen / GetCurrentPortUsage / Close (read-only!) */
        if (!p_ComDBOpen || !p_ComDBClose || !p_ComDBGetCurrentPortUsage) { snprintf(out, cap, "noexport"); return; }
        HANDLE h = NULL;
        LONG r1 = (a % 6 == 0) ? p_ComDBOpen(NULL) : p_ComDBOpen(&h);
        BYTE buf[32];
        memset(buf, 0, sizeof(buf));
        DWORD maxp = 0;
        ULONG rtype = (b % 3 == 0) ? 0u /* BITS */ : ((b % 3 == 1) ? 1u /* BYTES */ : 99u);
        LONG r2 = h ? p_ComDBGetCurrentPortUsage(h, (c & 1) ? buf : NULL, (c & 1) ? sizeof(buf) : 0, rtype, &maxp)
                    : p_ComDBGetCurrentPortUsage(NULL, buf, sizeof(buf), 0, &maxp);
        LONG r3 = h ? p_ComDBClose(h) : p_ComDBClose(NULL);
        snprintf(out, cap, "comdb:%ld:%d:%ld:%d:%ld", (long)r1, h != NULL, (long)r2, maxp > 0, (long)r3);
        return;
    }
    case 6: { /* wsdapi.dll LinkedMemory tree alloc / attach / detach / free */
        if (!p_WSDAllocateLinkedMemory || !p_WSDFreeLinkedMemory) { snprintf(out, cap, "noexport"); return; }
        BYTE *par = (BYTE *)p_WSDAllocateLinkedMemory(NULL, 32 + (a % 64));
        BYTE *c1  = par ? (BYTE *)p_WSDAllocateLinkedMemory(par, 16) : NULL;
        BYTE *c2  = (BYTE *)p_WSDAllocateLinkedMemory(NULL, 24);
        if (par && c2 && p_WSDAttachLinkedMemory) p_WSDAttachLinkedMemory(par, c2);
        if (c2 && (b & 1) && p_WSDDetachLinkedMemory) {
            p_WSDDetachLinkedMemory(c2);
            p_WSDFreeLinkedMemory(c2);
            c2 = NULL;
        }
        int okp = (par != NULL), okc1 = (c1 != NULL);
        if (par) p_WSDFreeLinkedMemory(par); /* frees c1 (and c2 if still attached) */
        else if (c2) p_WSDFreeLinkedMemory(c2);
        p_WSDFreeLinkedMemory(NULL);
        snprintf(out, cap, "wsd_mem:%d:%d:%d", okp, okc1, (int)(b & 1));
        return;
    }
    case 7: { /* wsdapi.dll WSDXMLCreateContext / GetNameFromBuiltinNamespace / BuildAny / AddChild */
        if (!p_WSDXMLCreateContext || !p_WSDXMLGetNameFromBuiltinNamespace) { snprintf(out, cap, "noexport"); return; }
        void *ctx = NULL;
        HRESULT hr1 = p_WSDXMLCreateContext((a % 6 == 0) ? NULL : &ctx);
        if (ctx) com_release(ctx);
        static const WCHAR *nss[] = {
            L"http://www.w3.org/2003/05/soap-envelope",
            L"http://schemas.xmlsoap.org/ws/2004/08/addressing",
            L"http://example.invalid/none",
            NULL
        };
        static const WCHAR *nms[] = { L"Envelope", L"Address", L"Foo", NULL };
        S103_WSDXML_NAME *nm = NULL;
        HRESULT hr2 = p_WSDXMLGetNameFromBuiltinNamespace(nss[b % 4], nms[b % 4], &nm);
        HRESULT hr3 = E_NOTIMPL;
        void *el = NULL;
        if (SUCCEEDED(hr2) && nm && p_WSDXMLBuildAnyForSingleElement) {
            hr3 = p_WSDXMLBuildAnyForSingleElement(nm, L"val", &el);
            if (el && p_WSDFreeLinkedMemory) p_WSDFreeLinkedMemory(el);
        }
        if (nm && p_WSDFreeLinkedMemory) p_WSDFreeLinkedMemory(nm);
        snprintf(out, cap, "wsd_xml:%08lX:%08lX:%d:%08lX:%d", H(hr1), H(hr2), nm != NULL, H(hr3), el != NULL);
        return;
    }
    case 8: { /* wsdapi.dll WSDCreateUdp/Http Address & MessageParameters */
        void *u1 = NULL, *u2 = NULL, *h1 = NULL, *h2 = NULL;
        HRESULT r1 = p_WSDCreateUdpAddress ? p_WSDCreateUdpAddress((a % 5 == 0) ? NULL : &u1) : E_NOTIMPL;
        HRESULT r2 = p_WSDCreateUdpMessageParameters ? p_WSDCreateUdpMessageParameters((a % 5 == 1) ? NULL : &u2) : E_NOTIMPL;
        HRESULT r3 = p_WSDCreateHttpAddress ? p_WSDCreateHttpAddress((a % 5 == 2) ? NULL : &h1) : E_NOTIMPL;
        HRESULT r4 = p_WSDCreateHttpMessageParameters ? p_WSDCreateHttpMessageParameters((a % 5 == 3) ? NULL : &h2) : E_NOTIMPL;
        int m = (u1 != NULL) | ((u2 != NULL) << 1) | ((h1 != NULL) << 2) | ((h2 != NULL) << 3);
        com_release(u1); com_release(u2); com_release(h1); com_release(h2);
        snprintf(out, cap, "wsd_obj:%08lX:%08lX:%08lX:%08lX:%x", H(r1), H(r2), H(r3), H(r4), m);
        return;
    }
    case 9: { /* wsdapi.dll WSDUriEncode / WSDUriDecode / WSDCompareEndpoints (if exported) */
        if (!p_WSDUriEncode || !p_WSDUriDecode) {
            int ce = (p_WSDCompareEndpoints != NULL);
            snprintf(out, cap, "wsd_uri:noexport:%d", ce);
            return;
        }
        static const WCHAR *srcs[] = { L"hello world/a?b=1&c=2", L"simple", L"" };
        const WCHAR *s = srcs[a % 3];
        LPWSTR enc = NULL, dec = NULL;
        DWORD ecch = 0, dcch = 0;
        HRESULT r1 = p_WSDUriEncode(s, (DWORD)wcslen(s), &enc, &ecch);
        HRESULT r2 = (SUCCEEDED(r1) && enc) ? p_WSDUriDecode(enc, ecch, &dec, &dcch) : E_FAIL;
        int eq = (SUCCEEDED(r2) && dec && wcscmp(dec, s) == 0);
        if (dec && p_WSDFreeLinkedMemory) p_WSDFreeLinkedMemory(dec);
        if (enc && p_WSDFreeLinkedMemory) p_WSDFreeLinkedMemory(enc);
        HRESULT r3 = p_WSDCompareEndpoints ? p_WSDCompareEndpoints(NULL, NULL) : E_NOTIMPL;
        snprintf(out, cap, "wsd_uri:%08lX:%lu:%08lX:%d:%08lX", H(r1), H(ecch), H(r2), eq, H(r3));
        return;
    }
    }
}

static void fuzz_s103_clus_traffic_ndf(void)
{
    int ok;
    memset(&D4, 0, sizeof(D4));
    GUARD_TRY
    D4.m_clus = LoadLibraryA("clusapi.dll");
    D4.m_tc   = LoadLibraryA("traffic.dll");
    D4.m_ndf  = LoadLibraryA("ndfapi.dll");
    D4.m_msp  = LoadLibraryA("msports.dll");
    D4.m_wsd  = LoadLibraryA("wsdapi.dll");

    LOAD(D4.m_clus, GetNodeClusterState);
    LOAD(D4.m_clus, OpenCluster);
    LOAD(D4.m_clus, CloseCluster);
    LOAD(D4.m_clus, ClusterOpenEnum);
    LOAD(D4.m_clus, ClusterCloseEnum);
    LOAD(D4.m_clus, CreateClusterNotifyPort);
    LOAD(D4.m_clus, CloseClusterNotifyPort);

    LOAD(D4.m_tc, TcRegisterClient);
    LOAD(D4.m_tc, TcDeregisterClient);
    LOAD(D4.m_tc, TcEnumerateInterfaces);
    LOAD(D4.m_tc, TcOpenInterfaceW);
    LOAD(D4.m_tc, TcCloseInterface);
    LOAD(D4.m_tc, TcAddFlow);

    LOAD(D4.m_ndf, NdfCreateConnectivityIncident);
    LOAD(D4.m_ndf, NdfCreateDNSIncident);
    LOAD(D4.m_ndf, NdfCreateWebIncident);
    LOAD(D4.m_ndf, NdfCreateSharingIncident);
    LOAD(D4.m_ndf, NdfCreateIncident);
    LOAD(D4.m_ndf, NdfCloseIncident);

    LOAD(D4.m_msp, ComDBOpen);
    LOAD(D4.m_msp, ComDBClose);
    LOAD(D4.m_msp, ComDBGetCurrentPortUsage);

    LOAD(D4.m_wsd, WSDAllocateLinkedMemory);
    LOAD(D4.m_wsd, WSDAttachLinkedMemory);
    LOAD(D4.m_wsd, WSDDetachLinkedMemory);
    LOAD(D4.m_wsd, WSDFreeLinkedMemory);
    LOAD(D4.m_wsd, WSDXMLCreateContext);
    LOAD(D4.m_wsd, WSDXMLGetNameFromBuiltinNamespace);
    LOAD(D4.m_wsd, WSDXMLBuildAnyForSingleElement);
    LOAD(D4.m_wsd, WSDXMLAddChild);
    LOAD(D4.m_wsd, WSDXMLAddSibling);
    LOAD(D4.m_wsd, WSDXMLCleanupElement);
    LOAD(D4.m_wsd, WSDCreateUdpAddress);
    LOAD(D4.m_wsd, WSDCreateUdpMessageParameters);
    LOAD(D4.m_wsd, WSDCreateHttpAddress);
    LOAD(D4.m_wsd, WSDCreateHttpMessageParameters);
    LOAD(D4.m_wsd, WSDUriEncode);
    LOAD(D4.m_wsd, WSDUriDecode);
    LOAD(D4.m_wsd, WSDCompareEndpoints);
    GUARD_END

    ok = (D4.m_clus || D4.m_tc || D4.m_ndf || D4.m_msp || D4.m_wsd);
    run_domain("s103_clus_traffic_ndf", 0x1030404ULL, 10, ok, "nodll", d4_step);
}

/* ============================================================================
 * DOMAIN 5: fuzz.s103_mscms_bth_query_ndde (200 steps)
 * mscms.dll, bthprops.cpl, query.dll, nddeapi.dll
 * ============================================================================ */

typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} S103_PROFILE;

typedef struct {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFields;
    LPCWSTR pDeviceName;
    DWORD dwMediaType;
    DWORD dwDitheringMode;
    DWORD dwResolution[2];
    DWORD dwCMMType;
    DWORD dwClass;
    DWORD dwDataColorSpace;
    DWORD dwConnectionSpace;
    DWORD dwSignature;
    DWORD dwPlatform;
    DWORD dwProfileFlags;
    DWORD dwManufacturer;
    DWORD dwModel;
    DWORD dwAttributes[2];
    DWORD dwRenderingIntent;
    DWORD dwCreator;
    DWORD dwDeviceClass;
} S103_ENUMTYPEW;

typedef struct {
    DWORD dwSize;
} S103_BTH_RADIO_PARAMS;

typedef struct {
    DWORD  dwSize;
    BOOL   fReturnAuthenticated;
    BOOL   fReturnRemembered;
    BOOL   fReturnUnknown;
    BOOL   fReturnConnected;
    BOOL   fIssueInquiry;
    UCHAR  cTimeoutMultiplier;
    HANDLE hRadio;
} S103_BTH_SEARCH_PARAMS;

typedef struct {
    DWORD cbStruct;
    DWORD cWordList;
    DWORD cPersistentIndex;
    DWORD cQueries;
    DWORD cDocuments;
    DWORD cFreshTest;
    DWORD dwMergeProgress;
    DWORD eState;
    DWORD cFilteredDocuments;
    DWORD cTotalDocuments;
    DWORD cPendingScans;
    DWORD dwIndexSize;
    DWORD cUniqueKeys;
    DWORD cSecQDocuments;
    DWORD dwPropCacheSize;
} S103_CI_STATE;

_Static_assert(sizeof(S103_PROFILE) == (sizeof(void *) == 8 ? 24 : 12), "PROFILE size");
_Static_assert(sizeof(S103_ENUMTYPEW) == (sizeof(void *) == 8 ? 96 : 88), "ENUMTYPEW size");
_Static_assert(sizeof(S103_BTH_SEARCH_PARAMS) == (sizeof(void *) == 8 ? 40 : 32), "BTH_SEARCH size");
_Static_assert(sizeof(S103_CI_STATE) == 60, "CI_STATE size");

static struct {
    HMODULE m_mscms;
    HMODULE m_bth;
    HMODULE m_query;
    HMODULE m_ndde;
} D5;

/* mscms.dll */
static HANDLE  (WINAPI *p_OpenColorProfileW)(S103_PROFILE *, DWORD, DWORD, DWORD);
static HANDLE  (WINAPI *p_OpenColorProfileA)(S103_PROFILE *, DWORD, DWORD, DWORD);
static BOOL    (WINAPI *p_CloseColorProfile)(HANDLE);
static BOOL    (WINAPI *p_IsColorProfileValid)(HANDLE, PBOOL);
static BOOL    (WINAPI *p_GetColorDirectoryW)(LPCWSTR, LPWSTR, PDWORD);
static BOOL    (WINAPI *p_GetColorDirectoryA)(LPCSTR, LPSTR, PDWORD);
static BOOL    (WINAPI *p_GetStandardColorSpaceProfileW)(LPCWSTR, DWORD, LPWSTR, PDWORD);
static BOOL    (WINAPI *p_GetStandardColorSpaceProfileA)(LPCSTR, DWORD, LPSTR, PDWORD);
static BOOL    (WINAPI *p_EnumColorProfilesW)(LPCWSTR, S103_ENUMTYPEW *, PBYTE, PDWORD, PDWORD);
static BOOL    (WINAPI *p_WcsGetUsePerUserProfiles)(LPCWSTR, DWORD, PBOOL);
static BOOL    (WINAPI *p_InternalRefreshCalibration)(LPCWSTR, DWORD);
static HRESULT (WINAPI *p_ColorCplInitialize)(void);
static HRESULT (WINAPI *p_ColorCplUninitialize)(void);
static HRESULT (WINAPI *p_ColorCplGetDefaultRenderingIntentScope)(DWORD *);
static HRESULT (WINAPI *p_ColorCplHasSystemWideAssociationListChanged)(LPCWSTR, DWORD, PBOOL);

/* bthprops.cpl */
static DWORD  (WINAPI *p_BluetoothMapClassOfDeviceToImageIndex)(ULONG);
static DWORD  (WINAPI *p_BluetoothMapClassOfDeviceToString)(ULONG);
static BOOL   (WINAPI *p_BluetoothIsVersionAvailable)(UCHAR, UCHAR);
static HANDLE (WINAPI *p_BluetoothFindFirstRadio)(const S103_BTH_RADIO_PARAMS *, HANDLE *);
static BOOL   (WINAPI *p_BluetoothFindRadioClose)(HANDLE);
static HANDLE (WINAPI *p_BluetoothFindFirstDevice)(const S103_BTH_SEARCH_PARAMS *, void *);
static BOOL   (WINAPI *p_BluetoothFindDeviceClose)(HANDLE);
static DWORD  (WINAPI *p_BluetoothGetRadioInfo)(HANDLE, void *);
static DWORD  (WINAPI *p_BluetoothGetDeviceInfo)(HANDLE, void *);
static BOOL   (WINAPI *p_BluetoothIsDiscoverable)(HANDLE);
static BOOL   (WINAPI *p_BluetoothIsConnectable)(HANDLE);

/* query.dll */
static HRESULT (WINAPI *p_CIState)(LPCWSTR, LPCWSTR, S103_CI_STATE *);
static HRESULT (WINAPI *p_LocateCatalogsW)(LPCWSTR, ULONG, LPWSTR, ULONG *, LPWSTR, ULONG *);
static HRESULT (WINAPI *p_LocateCatalogsA)(LPCSTR, ULONG, LPSTR, ULONG *, LPSTR, ULONG *);
static HRESULT (WINAPI *p_CIBuildQueryNode)(LPCWSTR, WORD, const void *, void **, ULONG, const void *, LCID);
static HRESULT (WINAPI *p_CIBuildQueryTree)(const void *, WORD, ULONG, const void *const *, void **);
static HRESULT (WINAPI *p_CITextToSelectTree)(LPCWSTR, void **, ULONG, void *, LCID);
static HRESULT (WINAPI *p_CITextToSelectTreeEx)(LPCWSTR, ULONG, void **, ULONG, void *, LCID);
static HRESULT (WINAPI *p_CITextToFullTree)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, void **, ULONG, void *, LCID);
static HRESULT (WINAPI *p_LoadIFilter)(LPCWSTR, IUnknown *, void **);

/* nddeapi.dll */
static BOOL  (WINAPI *p_NDdeIsValidShareNameW)(LPWSTR);
static BOOL  (WINAPI *p_NDdeIsValidShareNameA)(LPSTR);
static BOOL  (WINAPI *p_NDdeIsValidAppTopicListW)(LPWSTR);
static UINT  (WINAPI *p_NDdeGetErrorStringW)(UINT, LPWSTR, DWORD);
static UINT  (WINAPI *p_NDdeGetErrorStringA)(UINT, LPSTR, DWORD);
static UINT  (WINAPI *p_NDdeShareEnumW)(LPWSTR, UINT, LPBYTE, DWORD, LPDWORD, LPDWORD);
static UINT  (WINAPI *p_NDdeShareEnumA)(LPSTR, UINT, LPBYTE, DWORD, LPDWORD, LPDWORD);
static UINT  (WINAPI *p_NDdeShareGetInfoW)(LPWSTR, LPWSTR, UINT, LPBYTE, DWORD, LPDWORD, LPWORD);

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* mscms: GetColorDirectory + GetStandardColorSpaceProfileW/A */
        if (!p_GetColorDirectoryW || !p_GetStandardColorSpaceProfileW) { snprintf(out, cap, "noexport"); return; }
        WCHAR dir[MAX_PATH] = L"";
        DWORD cb = (a % 3 == 0) ? 0u : (DWORD)sizeof(dir);
        SetLastError(0);
        BOOL r1 = p_GetColorDirectoryW(NULL, (a % 3 == 0) ? NULL : dir, &cb);
        DWORD e1 = GetLastError();
        static const DWORD scs[] = { 0x73524742u /* LCS_sRGB */, 0x57696E20u /* LCS_WINDOWS_COLOR_SPACE */, 0x12345678u };
        WCHAR pbuf[MAX_PATH] = L"";
        DWORD pcb = (b % 3 == 0) ? 0u : (DWORD)sizeof(pbuf);
        SetLastError(0);
        BOOL r2 = p_GetStandardColorSpaceProfileW(NULL, scs[c % 3], (b % 3 == 0) ? NULL : pbuf, &pcb);
        DWORD e2 = GetLastError();
        char abuf[MAX_PATH] = "";
        DWORD acb = (DWORD)sizeof(abuf);
        BOOL r3 = p_GetStandardColorSpaceProfileA ? p_GetStandardColorSpaceProfileA(NULL, scs[c % 3], abuf, &acb) : -1;
        snprintf(out, cap, "cms_s:%d:%lu:%d:%d:%lu:%d:%d", r1 ? 1 : 0, H(e1), cb > 0, r2 ? 1 : 0, H(e2), pcb > 0, r3 ? 1 : 0);
        return;
    }
    case 1: { /* mscms: OpenColorProfileW/A + IsColorProfileValid + CloseColorProfile */
        if (!p_OpenColorProfileW || !p_CloseColorProfile) { snprintf(out, cap, "noexport"); return; }
        BYTE fake_icc[132];
        memset(fake_icc, 0, sizeof(fake_icc));
        /* Minimal ICC header bytes: big-endian size 132 + 'acsp' signature at offset 36 */
        fake_icc[3] = 132;
        if (a & 1) { fake_icc[36] = 'a'; fake_icc[37] = 'c'; fake_icc[38] = 's'; fake_icc[39] = 'p'; }
        S103_PROFILE pr;
        if (b % 3 == 0) {
            pr.dwType = 2 /* PROFILE_MEMBUFFER */;
            pr.pProfileData = fake_icc;
            pr.cbDataSize = sizeof(fake_icc);
        } else {
            static WCHAR nofile[] = L"Z:\\no_such_profile_103.icc";
            pr.dwType = 1 /* PROFILE_FILENAME */;
            pr.pProfileData = nofile;
            pr.cbDataSize = (DWORD)sizeof(nofile);
        }
        SetLastError(0);
        HANDLE hp = p_OpenColorProfileW((c % 5 == 0) ? NULL : &pr, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
        DWORD e1 = GetLastError();
        BOOL valid = -1;
        BOOL rv = (hp && p_IsColorProfileValid) ? p_IsColorProfileValid(hp, &valid) : FALSE;
        BOOL rc = hp ? p_CloseColorProfile(hp) : p_CloseColorProfile(NULL);
        snprintf(out, cap, "cms_op:%d:%lu:%d:%d:%d", hp != NULL, H(e1), rv ? 1 : 0, valid, rc ? 1 : 0);
        return;
    }
    case 2: { /* mscms: EnumColorProfilesW + WcsGetUsePerUserProfiles */
        S103_ENUMTYPEW et;
        memset(&et, 0, sizeof(et));
        et.dwSize = (a % 4 == 0) ? 8u : (DWORD)sizeof(et);
        et.dwVersion = 0x0300u; /* ENUM_TYPE_VERSION */
        DWORD cb = 0, np = 0;
        SetLastError(0);
        BOOL r1 = p_EnumColorProfilesW ? p_EnumColorProfilesW(NULL, &et, NULL, &cb, &np) : -1;
        DWORD e1 = GetLastError();
        BOOL per_user = -1;
        SetLastError(0);
        BOOL r2 = p_WcsGetUsePerUserProfiles ? p_WcsGetUsePerUserProfiles(L"DISPLAY", 0x6D6E7472u /* CLASS_MONITOR */, (b % 5 == 0) ? NULL : &per_user) : -1;
        DWORD e2 = GetLastError();
        snprintf(out, cap, "cms_en:%d:%lu:%d:%d:%lu", r1 ? 1 : 0, H(e1), cb > 0, r2 ? 1 : 0, H(e2));
        return;
    }
    case 3: { /* mscms: InternalRefreshCalibration + ColorCpl* (read-only / invalid) */
        BOOL r1 = p_InternalRefreshCalibration ? p_InternalRefreshCalibration((a & 1) ? NULL : L"NoSuchDisp103", 0) : -1;
        HRESULT h1 = p_ColorCplInitialize ? p_ColorCplInitialize() : E_NOTIMPL;
        DWORD scope = 99;
        HRESULT h2 = p_ColorCplGetDefaultRenderingIntentScope ? p_ColorCplGetDefaultRenderingIntentScope((b % 4 == 0) ? NULL : &scope) : E_NOTIMPL;
        BOOL chg = -1;
        HRESULT h3 = p_ColorCplHasSystemWideAssociationListChanged ? p_ColorCplHasSystemWideAssociationListChanged(L"DISPLAY", 0x6D6E7472u, &chg) : E_NOTIMPL;
        HRESULT h4 = p_ColorCplUninitialize ? p_ColorCplUninitialize() : E_NOTIMPL;
        snprintf(out, cap, "cms_cpl:%d:%08lX:%08lX:%08lX:%08lX", r1 ? 1 : 0, H(h1), H(h2), H(h3), H(h4));
        return;
    }
    case 4: { /* bthprops.cpl: BluetoothMapClassOfDeviceToImageIndex / ToString + IsVersionAvailable */
        static const ULONG cods[] = { 0u, 0x000104u, 0x00010Cu, 0x000204u, 0x000404u, 0x000540u, 0x000680u, 0xFFFFFFFFu };
        ULONG cod = cods[a % 8];
        DWORD idx = p_BluetoothMapClassOfDeviceToImageIndex ? p_BluetoothMapClassOfDeviceToImageIndex(cod) : 0xFFFFFFFFu;
        DWORD sid = p_BluetoothMapClassOfDeviceToString ? p_BluetoothMapClassOfDeviceToString(cod) : 0xFFFFFFFFu;
        BOOL v1 = p_BluetoothIsVersionAvailable ? p_BluetoothIsVersionAvailable(2, 0) : -1;
        BOOL v2 = p_BluetoothIsVersionAvailable ? p_BluetoothIsVersionAvailable(99, 0) : -1;
        snprintf(out, cap, "bth_cod:%08lX:%lu:%lu:%d:%d", H(cod), H(idx), H(sid), v1 ? 1 : 0, v2 ? 1 : 0);
        return;
    }
    case 5: { /* bthprops.cpl: BluetoothFindFirstRadio / Device (fIssueInquiry=FALSE!) / Info */
        S103_BTH_RADIO_PARAMS rp;
        rp.dwSize = (a % 3 == 0) ? 0u : (DWORD)sizeof(rp);
        HANDLE hr = NULL;
        SetLastError(0);
        HANDLE hf = p_BluetoothFindFirstRadio ? p_BluetoothFindFirstRadio((b % 5 == 0) ? NULL : &rp, &hr) : NULL;
        DWORD e1 = GetLastError();
        if (hr) CloseHandle(hr);
        if (hf && p_BluetoothFindRadioClose) p_BluetoothFindRadioClose(hf);
        S103_BTH_SEARCH_PARAMS sp;
        memset(&sp, 0, sizeof(sp));
        sp.dwSize = (a % 3 == 0) ? 0u : (DWORD)sizeof(sp);
        sp.fReturnAuthenticated = TRUE;
        sp.fIssueInquiry = FALSE; /* NEVER issue live radio inquiry */
        BYTE dinfo[560];
        memset(dinfo, 0, sizeof(dinfo));
        *(DWORD *)dinfo = 560;
        SetLastError(0);
        HANDLE hfd = p_BluetoothFindFirstDevice ? p_BluetoothFindFirstDevice((c % 5 == 0) ? NULL : &sp, dinfo) : NULL;
        DWORD e2 = GetLastError();
        if (hfd && p_BluetoothFindDeviceClose) p_BluetoothFindDeviceClose(hfd);
        BOOL disc = p_BluetoothIsDiscoverable ? p_BluetoothIsDiscoverable(NULL) : -1;
        BOOL conn = p_BluetoothIsConnectable ? p_BluetoothIsConnectable(NULL) : -1;
        snprintf(out, cap, "bth_f:%d:%lu:%d:%lu:%d:%d", hf != NULL, H(e1), hfd != NULL, H(e2), disc ? 1 : 0, conn ? 1 : 0);
        return;
    }
    case 6: { /* query.dll: CIState + LocateCatalogsW / A + LoadIFilter */
        S103_CI_STATE st;
        memset(&st, 0, sizeof(st));
        st.cbStruct = (a % 3 == 0) ? 4u : (DWORD)sizeof(st);
        HRESULT h1 = p_CIState ? p_CIState((b & 1) ? L"NoSuchCatalog103" : NULL, L".", (c % 5 == 0) ? NULL : &st) : E_NOTIMPL;
        WCHAR mach[64] = L"", cat[64] = L"";
        ULONG cm = 64, cc = 64;
        HRESULT h2 = p_LocateCatalogsW ? p_LocateCatalogsW((b & 1) ? L"C:\\" : NULL, 0, mach, &cm, cat, &cc) : E_NOTIMPL;
        void *flt = NULL;
        HRESULT h3 = p_LoadIFilter ? p_LoadIFilter(L"Z:\\no_such_103.txt", NULL, &flt) : E_NOTIMPL;
        if (flt) com_release(flt);
        snprintf(out, cap, "qry_st:%08lX:%08lX:%08lX:%d", H(h1), H(h2), H(h3), flt != NULL);
        return;
    }
    case 7: { /* query.dll: CIBuildQueryNode / Tree + CITextToSelectTree / FullTree */
        if (!p_CITextToSelectTree && !p_CIBuildQueryNode) { snprintf(out, cap, "qry_t:noexport"); return; }
        void *t1 = NULL, *t2 = NULL, *t3 = NULL;
        HRESULT h1 = p_CITextToSelectTree ? p_CITextToSelectTree((a & 1) ? L"hello" : L"", (b % 5 == 0) ? NULL : &t1, 0, NULL, 0x0409) : E_NOTIMPL;
        HRESULT h2 = p_CITextToFullTree ? p_CITextToFullTree(L"hello", L"Path", NULL, NULL, (b % 5 == 1) ? NULL : &t2, 0, NULL, 0x0409) : E_NOTIMPL;
        HRESULT h3 = p_CIBuildQueryNode ? p_CIBuildQueryNode(L"System.FileName", 1 /* DBOP_equal */, NULL, (b % 5 == 2) ? NULL : &t3, 0, NULL, 0x0409) : E_NOTIMPL;
        if (t1 && p_CoTaskMemFree) p_CoTaskMemFree(t1);
        if (t2 && p_CoTaskMemFree) p_CoTaskMemFree(t2);
        if (t3 && p_CoTaskMemFree) p_CoTaskMemFree(t3);
        snprintf(out, cap, "qry_t:%08lX:%d:%08lX:%d:%08lX:%d", H(h1), t1 != NULL, H(h2), t2 != NULL, H(h3), t3 != NULL);
        return;
    }
    case 8: { /* nddeapi.dll: NDdeIsValidShareNameW/A + IsValidAppTopicListW + GetErrorStringW/A */
        if (!p_NDdeIsValidShareNameW || !p_NDdeGetErrorStringW) { snprintf(out, cap, "noexport"); return; }
        static WCHAR wsh0[] = L"Share1$", wsh1[] = L"", wsh2[] = L"Bad\\Name";
        static char  ash0[] = "Share1$",  ash1[] = "",  ash2[] = "Bad\\Name";
        WCHAR *ws = (a % 4 == 0) ? wsh0 : ((a % 4 == 1) ? wsh1 : ((a % 4 == 2) ? wsh2 : NULL));
        char  *as = (a % 4 == 0) ? ash0 : ((a % 4 == 1) ? ash1 : ((a % 4 == 2) ? ash2 : NULL));
        BOOL rw = p_NDdeIsValidShareNameW(ws);
        BOOL ra = p_NDdeIsValidShareNameA ? p_NDdeIsValidShareNameA(as) : -1;
        static WCHAR app0[] = L"App|Topic\0";
        static WCHAR app1[] = L"NoPipe\0";
        BOOL rt = p_NDdeIsValidAppTopicListW ? p_NDdeIsValidAppTopicListW((b & 1) ? app0 : app1) : -1;
        WCHAR eb[128] = L"";
        static const UINT ecodes[] = { 0, 1, 2, 16, 30, 9999 };
        UINT re = p_NDdeGetErrorStringW(ecodes[c % 6], (b % 5 == 0) ? NULL : eb, (b % 5 == 1) ? 0u : 128u);
        snprintf(out, cap, "ndde_v:%d:%d:%d:%u:%d", rw ? 1 : 0, ra ? 1 : 0, rt ? 1 : 0, re, eb[0] != 0);
        return;
    }
    case 9: { /* nddeapi.dll: NDdeShareEnumW/A + NDdeShareGetInfoW */
        if (!p_NDdeShareEnumW || !p_NDdeShareGetInfoW) { snprintf(out, cap, "noexport"); return; }
        BYTE buf[512];
        memset(buf, 0, sizeof(buf));
        DWORD ne = 0, avail = 0;
        UINT r1 = p_NDdeShareEnumW(NULL, (a & 1) ? 0u : 99u, buf, (b % 3 == 0) ? 0u : sizeof(buf), &ne, &avail);
        UINT r2 = p_NDdeShareEnumA ? p_NDdeShareEnumA(NULL, 0u, buf, sizeof(buf), &ne, &avail) : 0xFFFFu;
        WORD items = 0;
        static WCHAR noshare[] = L"NoSuchShare103$";
        UINT r3 = p_NDdeShareGetInfoW(NULL, (c & 1) ? noshare : NULL, 2u, buf, sizeof(buf), &avail, &items);
        snprintf(out, cap, "ndde_e:%u:%u:%u", r1, r2, r3);
        return;
    }
    }
}

static void fuzz_s103_mscms_bth_query_ndde(void)
{
    int ok;
    memset(&D5, 0, sizeof(D5));
    GUARD_TRY
    D5.m_mscms = LoadLibraryA("mscms.dll");
    D5.m_bth   = LoadLibraryA("bthprops.cpl");
    D5.m_query = LoadLibraryA("query.dll");
    D5.m_ndde  = LoadLibraryA("nddeapi.dll");

    LOAD(D5.m_mscms, OpenColorProfileW);
    LOAD(D5.m_mscms, OpenColorProfileA);
    LOAD(D5.m_mscms, CloseColorProfile);
    LOAD(D5.m_mscms, IsColorProfileValid);
    LOAD(D5.m_mscms, GetColorDirectoryW);
    LOAD(D5.m_mscms, GetColorDirectoryA);
    LOAD(D5.m_mscms, GetStandardColorSpaceProfileW);
    LOAD(D5.m_mscms, GetStandardColorSpaceProfileA);
    LOAD(D5.m_mscms, EnumColorProfilesW);
    LOAD(D5.m_mscms, WcsGetUsePerUserProfiles);
    LOAD(D5.m_mscms, InternalRefreshCalibration);
    LOAD(D5.m_mscms, ColorCplInitialize);
    LOAD(D5.m_mscms, ColorCplUninitialize);
    LOAD(D5.m_mscms, ColorCplGetDefaultRenderingIntentScope);
    LOAD(D5.m_mscms, ColorCplHasSystemWideAssociationListChanged);

    LOAD(D5.m_bth, BluetoothMapClassOfDeviceToImageIndex);
    LOAD(D5.m_bth, BluetoothMapClassOfDeviceToString);
    LOAD(D5.m_bth, BluetoothIsVersionAvailable);
    LOAD(D5.m_bth, BluetoothFindFirstRadio);
    LOAD(D5.m_bth, BluetoothFindRadioClose);
    LOAD(D5.m_bth, BluetoothFindFirstDevice);
    LOAD(D5.m_bth, BluetoothFindDeviceClose);
    LOAD(D5.m_bth, BluetoothGetRadioInfo);
    LOAD(D5.m_bth, BluetoothGetDeviceInfo);
    LOAD(D5.m_bth, BluetoothIsDiscoverable);
    LOAD(D5.m_bth, BluetoothIsConnectable);

    LOAD(D5.m_query, CIState);
    LOAD(D5.m_query, LocateCatalogsW);
    LOAD(D5.m_query, LocateCatalogsA);
    LOAD(D5.m_query, CIBuildQueryNode);
    LOAD(D5.m_query, CIBuildQueryTree);
    LOAD(D5.m_query, CITextToSelectTree);
    LOAD(D5.m_query, CITextToSelectTreeEx);
    LOAD(D5.m_query, CITextToFullTree);
    LOAD(D5.m_query, LoadIFilter);

    LOAD(D5.m_ndde, NDdeIsValidShareNameW);
    LOAD(D5.m_ndde, NDdeIsValidShareNameA);
    LOAD(D5.m_ndde, NDdeIsValidAppTopicListW);
    LOAD(D5.m_ndde, NDdeGetErrorStringW);
    LOAD(D5.m_ndde, NDdeGetErrorStringA);
    LOAD(D5.m_ndde, NDdeShareEnumW);
    LOAD(D5.m_ndde, NDdeShareEnumA);
    LOAD(D5.m_ndde, NDdeShareGetInfoW);
    GUARD_END

    ok = (D5.m_mscms || D5.m_bth || D5.m_query || D5.m_ndde);
    run_domain("s103_mscms_bth_query_ndde", 0x1030505ULL, 10, ok, "nodll", d5_step);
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
    printf("# sweep103_oracle: 5 stateful Wave #22 P3 domains x 200 steps = 1000 transitions\n");
    fuzz_s103_mprapi_ras();
    fuzz_s103_snmp_wsnmp_mgmt();
    fuzz_s103_tapi_odbc();
    fuzz_s103_clus_traffic_ndf();
    fuzz_s103_mscms_bth_query_ndde();
    common_cleanup();
    fflush(stdout);
    return 0;
}
