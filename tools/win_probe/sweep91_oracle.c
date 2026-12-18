/*
 * sweep91_oracle.c - Sweep Pack 91: Win11-WINEISM-Atoms-SPI-CryptAPI-Pipes-Scroll-DEP-Hooks-DbgHelp/NT-Security-Tokens/
 *                    GDI-DC-Clip-Transform-Path-DIB/User32-WindowPos-ZOrder/OLE-Moniker-ROT-Bind Fuzzer #57
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless and with hidden windows only:
 *   1. fuzz.win11_wineism_probes (200 steps): GlobalAddAtom(Ex)W/GlobalFindAtomW/GlobalGetAtomNameW/GlobalDeleteAtom with
 *                                  NtQueryInformationAtom ref counts, integer atoms and 255/256-char names, local atoms,
 *                                  a private Rtl atom table (Add/Lookup/Pin/Query/Delete/Empty), SystemParametersInfoW and
 *                                  SystemParametersInfoForDpi (NCM/ICONTITLELOGFONT/ICONMETRICS/BORDER, bad sizes and DPIs),
 *                                  rsaenh AES/3DES/RC4 plaintext-key CryptEncrypt/CryptDecrypt (modes, padding, short
 *                                  buffers, *pdwDataLen on error), a fixed RSA-512 key (PKCS#1/OAEP/bad-padding blocks,
 *                                  export rules), overlapped named pipes (ConnectNamedPipe/ReadFile/WriteFile event and
 *                                  OVERLAPPED state, GetOverlappedResult(Ex), CancelIoEx, skip-on-success modes),
 *                                  Set/GetScrollInfo/Range/Pos, EnableScrollBar/ShowScrollBar, app-local classes named like
 *                                  system controls, Get/SetProcessDEPPolicy, WH_CALLWNDPROCRET CWPRETSTRUCT fields and
 *                                  dbghelp UnDecorateSymbolName/Sym*SearchPathW/ImageRvaToVa/MakeSureDirectoryPathExists
 *   2. fuzz.nt_sec_tok_acl     (200 steps): OpenProcessToken/OpenThreadToken/DuplicateTokenEx/SetThreadToken/
 *                                  ImpersonateSelf/RevertToSelf, GetTokenInformation (type, impersonation level,
 *                                  elevation, integrity, session, groups/privileges shape, owner/primary group kind),
 *                                  CheckTokenMembership, AdjustTokenPrivileges on a duplicate, CreateWellKnownSid for every
 *                                  type, ConvertSidToStringSidW/ConvertStringSidToSidW, absolute and self-relative SDs,
 *                                  ACE add/get/delete, SDDL in both directions and AccessCheck with an impersonation token
 *   3. fuzz.gdi_dc_clip_xform  (200 steps): SaveDC/RestoreDC stacks, GM_ADVANCED world transforms, mapping modes with
 *                                  window/viewport origins and extents, DPtoLP/LPtoDP, clip regions (Select/Ext/Intersect/
 *                                  Exclude/Offset, GetClipBox/GetClipRgn/SelectClipPath), paths, and a 32-bpp DIB section
 *                                  read back through GetDIBits/SetDIBits/SetDIBitsToDevice/StretchDIBits
 *   4. fuzz.u32_winpos_zorder  (200 steps): hidden top-level, owned and child windows: SetWindowPos flags and z-order
 *                                  inserts, DeferWindowPos, MoveWindow, AdjustWindowRectEx(ForDpi), MapWindowPoints/
 *                                  ClientToScreen/ScreenToClient, Get/SetWindowPlacement, ShowWindow on children,
 *                                  EnableWindow, GetWindow relations, SetParent/GetParent/GetAncestor, child hit tests
 *   5. fuzz.ole_moniker_bind   (200 steps): Item/File/Generic-composite/Pointer/Class/Anti monikers, MkParseDisplayName,
 *                                  IMoniker GetDisplayName/ComposeWith/Inverse/Reduce/CommonPrefixWith/RelativePathTo/
 *                                  IsEqual/Hash/IsSystemMoniker/IsRunning, the running object table (only own entries
 *                                  are logged), CreateStreamOnHGlobal/GetHGlobalFromStream, CLSID/ProgID conversions and
 *                                  CoCreateGuid (version/variant only)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, atom or cookie values of shared tables, temp paths, times, user names or SIDs of
 * the runner.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <ole2.h>
#include <objidl.h>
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
static const BYTE kRsaBlob[308] = {
    0x07, 0x02, 0x00, 0x00, 0x00, 0xA4, 0x00, 0x00, 0x52, 0x53, 0x41, 0x32, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
    0xBF, 0x83, 0x81, 0x02, 0x9A, 0xB2, 0xDD, 0xF4, 0xE3, 0x75, 0x5C, 0x01, 0xDD, 0x78, 0x0F, 0xA2, 0x9B, 0x53, 0x18, 0x1D,
    0x47, 0xA4, 0x31, 0x55, 0x13, 0xAD, 0x99, 0x72, 0x31, 0x90, 0xB3, 0xBF, 0x1F, 0xC1, 0x29, 0xA7, 0xF7, 0x13, 0x5B, 0xC0,
    0x18, 0x59, 0x1F, 0x9F, 0xA0, 0xB1, 0x3D, 0x03, 0x6C, 0xB8, 0x3E, 0x19, 0x66, 0x4D, 0xBF, 0x29, 0x9E, 0xB0, 0x5C, 0x50,
    0x5B, 0xFD, 0x0C, 0xC2, 0xF7, 0xA2, 0xC5, 0x98, 0x6D, 0xFF, 0x5D, 0xED, 0xEA, 0xE9, 0xB2, 0xFA, 0x4F, 0x10, 0x7F, 0xC7,
    0xDA, 0x0F, 0x40, 0x2F, 0x28, 0xF0, 0x7D, 0x5E, 0xD8, 0x50, 0x1B, 0x24, 0xCF, 0x74, 0xB3, 0xFC, 0x79, 0x2B, 0x08, 0xD5,
    0xD9, 0x33, 0xC7, 0x87, 0x0B, 0x9D, 0x1F, 0x03, 0x14, 0x96, 0x9E, 0x97, 0x07, 0x7B, 0x18, 0xF7, 0x08, 0xB4, 0x6D, 0xCC,
    0xA8, 0xD1, 0x90, 0x22, 0x31, 0x85, 0x95, 0xC4, 0xF1, 0x22, 0x14, 0x1F, 0x99, 0x5A, 0x8E, 0xE6, 0x53, 0xEF, 0x9A, 0x0B,
    0x96, 0x1C, 0x75, 0xA1, 0xB8, 0xB3, 0x33, 0x9F, 0xCC, 0x37, 0x77, 0x4D, 0xC9, 0xCB, 0x63, 0x6B, 0x4E, 0xC4, 0xB6, 0x0E,
    0x29, 0x8A, 0xC8, 0x4C, 0x4D, 0xB3, 0xAB, 0x14, 0x83, 0x7C, 0x08, 0x37, 0xCF, 0xEF, 0x44, 0xBE, 0xCC, 0xDC, 0x58, 0xCB,
    0xE2, 0xA1, 0x9B, 0xC9, 0x68, 0xDE, 0xE5, 0x8A, 0xA7, 0xDE, 0xD0, 0x7C, 0x0C, 0x17, 0x89, 0x3A, 0x36, 0x80, 0x30, 0x0F,
    0x0E, 0x45, 0x8F, 0x76, 0x72, 0x5B, 0x95, 0xE4, 0x5F, 0x1E, 0x14, 0x9C, 0x38, 0x13, 0xC4, 0x2E, 0xBB, 0xBA, 0x6A, 0xE4,
    0x9E, 0x80, 0x9E, 0xD6, 0xB1, 0x42, 0xD5, 0xAC, 0x4D, 0x22, 0xA3, 0x02, 0xA6, 0x22, 0x94, 0x66, 0xE9, 0x9C, 0x2F, 0xC5,
    0x59, 0xB0, 0xAA, 0x71, 0x09, 0x6E, 0xB3, 0x90, 0x42, 0x05, 0x72, 0x64, 0x9C, 0x74, 0xA0, 0x7F, 0x0C, 0x2C, 0x8F, 0x23,
    0xD9, 0xB0, 0xE8, 0x79, 0x2A, 0xEA, 0xDE, 0x10, 0x53, 0xC2, 0x2D, 0xCD, 0xD2, 0x9C, 0x10, 0xFF, 0xD6, 0x8F, 0x0A, 0xCF,
    0xCD, 0x32, 0xF2, 0x9D, 0xB6, 0xD7, 0x63, 0x19,
};
static const BYTE kRsaCt_good[64] = {
    0x48, 0xA7, 0x30, 0x4C, 0xCE, 0x92, 0xAF, 0x91, 0xBA, 0xC7, 0xA5, 0x0F, 0x6E, 0xFD, 0xC7, 0x2A, 0x62, 0xCB, 0x9C, 0x5B,
    0x40, 0x2F, 0xE2, 0x62, 0x41, 0xC2, 0xD9, 0x28, 0x5C, 0xF5, 0x90, 0xCF, 0xF1, 0x6E, 0x38, 0x1D, 0xE6, 0x9C, 0x3C, 0x8C,
    0xEE, 0x8B, 0x42, 0x2B, 0x5D, 0x8A, 0x4E, 0xE5, 0xF2, 0x86, 0xCC, 0x6C, 0x36, 0x42, 0x71, 0x9D, 0x52, 0x18, 0x69, 0x4A,
    0x05, 0x4C, 0x53, 0x5A,
};
static const BYTE kRsaCt_oaep[64] = {
    0x0F, 0x4E, 0x09, 0x56, 0x01, 0x94, 0x88, 0x7C, 0xA7, 0x04, 0x56, 0xE0, 0xF5, 0x80, 0x00, 0xB7, 0x71, 0x68, 0x3B, 0x40,
    0xFD, 0x25, 0xDD, 0x16, 0xD6, 0xA2, 0xFF, 0x5E, 0xCA, 0x8E, 0xFA, 0x0B, 0xAD, 0x86, 0x7D, 0x5D, 0xF6, 0xA4, 0x01, 0x99,
    0x76, 0xFC, 0xAF, 0xD7, 0x9A, 0x99, 0xF8, 0x51, 0x96, 0xF8, 0x33, 0x80, 0x5C, 0xE3, 0x13, 0x5B, 0xE0, 0xA0, 0x84, 0x85,
    0xB7, 0x54, 0xF9, 0xB2,
};
static const BYTE kRsaCt_nosep[64] = {
    0x83, 0x39, 0xB9, 0xA7, 0x7F, 0x0C, 0x0D, 0x6E, 0x43, 0x58, 0x19, 0xD0, 0x15, 0xEE, 0x7E, 0x1F, 0xC2, 0xDB, 0x0A, 0xDC,
    0x16, 0xF5, 0x90, 0x2A, 0x7B, 0x22, 0x82, 0x1C, 0x8B, 0xF1, 0xEB, 0xC9, 0xE4, 0x50, 0xA6, 0x13, 0xA3, 0xBA, 0x76, 0xF8,
    0x25, 0x78, 0x21, 0xED, 0x36, 0xBC, 0xE6, 0x48, 0x82, 0xBF, 0x11, 0x89, 0x4B, 0x3D, 0x89, 0x1B, 0x42, 0x3D, 0x44, 0x24,
    0xAA, 0xA5, 0x58, 0x2B,
};
static const BYTE kRsaCt_type1[64] = {
    0xC2, 0x7C, 0x00, 0x35, 0xD4, 0x4D, 0xA4, 0xD5, 0xAD, 0x34, 0x8C, 0x56, 0x56, 0xE0, 0x70, 0xDF, 0xE7, 0x58, 0xB8, 0xB1,
    0x8A, 0xE2, 0xC9, 0xED, 0xD0, 0xC5, 0x97, 0xBE, 0xFF, 0x84, 0xD7, 0x1D, 0xDA, 0xFB, 0x12, 0x46, 0x8A, 0x6D, 0xDB, 0xDA,
    0x3C, 0xE5, 0x6B, 0x49, 0x19, 0x5C, 0x37, 0xE6, 0xFC, 0x63, 0x06, 0x07, 0xD5, 0xE5, 0x18, 0x89, 0xC3, 0xB3, 0x0A, 0x48,
    0x49, 0x10, 0x66, 0x0F,
};
static const BYTE kRsaCt_short[64] = {
    0x14, 0xF8, 0x98, 0x04, 0x96, 0x9A, 0xEB, 0x51, 0x37, 0x28, 0x7C, 0x57, 0x6E, 0xB1, 0xDB, 0xBF, 0x37, 0x6E, 0x3E, 0xD7,
    0x28, 0xC6, 0xAC, 0x21, 0x18, 0xD2, 0x4B, 0xC1, 0x63, 0x56, 0xA4, 0x61, 0xE7, 0x46, 0xCC, 0x4F, 0x1A, 0x3E, 0x92, 0x2C,
    0xA9, 0x2B, 0x48, 0xCA, 0xB0, 0x3B, 0x26, 0xC4, 0x26, 0x19, 0xF2, 0x60, 0x84, 0x4A, 0x42, 0x4D, 0x86, 0xCC, 0x31, 0xBE,
    0x8E, 0x4F, 0x99, 0x31,
};

/* =========================================================================
 * DOMAIN 1: Win11 vs Wine edge cases: atoms, SPI, CryptAPI, overlapped pipes, scroll bars, built-in class names, DEP,
 *           WH_CALLWNDPROCRET and dbghelp (200 steps)
 * ========================================================================= */
/* Global atoms live in the shared window-station table: only own names are used, stale values are re-checked by name
 * before a delete (a freed index may belong to another process), values are logged as kinds, and leftovers of an
 * earlier run are purged first. Pipes are single-threaded, so every completion happens inside one of our calls; a
 * pending operation is only waited for after CancelIoEx. SPI calls only read settings. */
typedef LONG SW_NTSTATUS;
static ATOM (WINAPI *p_GlobalAddAtomW)(LPCWSTR);
static ATOM (WINAPI *p_GlobalAddAtomExW)(LPCWSTR, DWORD);
static ATOM (WINAPI *p_GlobalFindAtomW)(LPCWSTR);
static UINT (WINAPI *p_GlobalGetAtomNameW)(ATOM, LPWSTR, int);
static ATOM (WINAPI *p_GlobalDeleteAtom)(ATOM);
static ATOM (WINAPI *p_AddAtomW)(LPCWSTR);
static ATOM (WINAPI *p_FindAtomW)(LPCWSTR);
static UINT (WINAPI *p_GetAtomNameW)(ATOM, LPWSTR, int);
static ATOM (WINAPI *p_DeleteAtom)(ATOM);
static SW_NTSTATUS (WINAPI *p_NtQueryInformationAtom)(USHORT, int, void *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_RtlCreateAtomTable)(ULONG, void **);
static SW_NTSTATUS (WINAPI *p_RtlDestroyAtomTable)(void *);
static SW_NTSTATUS (WINAPI *p_RtlAddAtomToAtomTable)(void *, const WCHAR *, USHORT *);
static SW_NTSTATUS (WINAPI *p_RtlLookupAtomInAtomTable)(void *, const WCHAR *, USHORT *);
static SW_NTSTATUS (WINAPI *p_RtlDeleteAtomFromAtomTable)(void *, USHORT);
static SW_NTSTATUS (WINAPI *p_RtlPinAtomInAtomTable)(void *, USHORT);
static SW_NTSTATUS (WINAPI *p_RtlQueryAtomInAtomTable)(void *, USHORT, ULONG *, ULONG *, WCHAR *, ULONG *);
static SW_NTSTATUS (WINAPI *p_RtlEmptyAtomTable)(void *, BOOLEAN);
static BOOL (WINAPI *p_SystemParametersInfoW)(UINT, UINT, void *, UINT);
static BOOL (WINAPI *p_SystemParametersInfoForDpi)(UINT, UINT, void *, UINT, UINT);
static BOOL (WINAPI *p_CryptAcquireContextW)(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
static BOOL (WINAPI *p_CryptReleaseContext)(HCRYPTPROV, DWORD);
static BOOL (WINAPI *p_CryptImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CryptExportKey)(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CryptDestroyKey)(HCRYPTKEY);
static BOOL (WINAPI *p_CryptEncrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CryptDecrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CryptGetKeyParam)(HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CryptSetKeyParam)(HCRYPTKEY, DWORD, const BYTE *, DWORD);
static HANDLE (WINAPI *p_CreateNamedPipeW)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, SECURITY_ATTRIBUTES *);
static BOOL (WINAPI *p_ConnectNamedPipe)(HANDLE, OVERLAPPED *);
static BOOL (WINAPI *p_DisconnectNamedPipe)(HANDLE);
static BOOL (WINAPI *p_PeekNamedPipe)(HANDLE, void *, DWORD, DWORD *, DWORD *, DWORD *);
static BOOL (WINAPI *p_SetNamedPipeHandleState)(HANDLE, DWORD *, DWORD *, DWORD *);
static BOOL (WINAPI *p_GetOverlappedResult)(HANDLE, OVERLAPPED *, DWORD *, BOOL);
static BOOL (WINAPI *p_GetOverlappedResultEx)(HANDLE, OVERLAPPED *, DWORD *, DWORD, BOOL);
static BOOL (WINAPI *p_CancelIoEx)(HANDLE, OVERLAPPED *);
static BOOL (WINAPI *p_SetFileCompletionNotificationModes)(HANDLE, UCHAR);
static HANDLE (WINAPI *p_CreateIoCompletionPort)(HANDLE, HANDLE, ULONG_PTR, DWORD);
static BOOL (WINAPI *p_GetQueuedCompletionStatus)(HANDLE, DWORD *, ULONG_PTR *, OVERLAPPED **, DWORD);
static DEP_SYSTEM_POLICY_TYPE (WINAPI *p_GetSystemDEPPolicy)(void);
static BOOL (WINAPI *p_GetProcessDEPPolicy)(HANDLE, DWORD *, BOOL *);
static BOOL (WINAPI *p_SetProcessDEPPolicy)(DWORD);
static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static BOOL (WINAPI *p_GetClassInfoExW)(HINSTANCE, LPCWSTR, WNDCLASSEXW *);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static LONG (WINAPI *p_GetWindowLongW)(HWND, int);
static int (WINAPI *p_SetScrollInfo)(HWND, int, const SCROLLINFO *, BOOL);
static BOOL (WINAPI *p_GetScrollInfo)(HWND, int, SCROLLINFO *);
static int (WINAPI *p_SetScrollPos)(HWND, int, int, BOOL);
static int (WINAPI *p_GetScrollPos)(HWND, int);
static BOOL (WINAPI *p_SetScrollRange)(HWND, int, int, int, BOOL);
static BOOL (WINAPI *p_GetScrollRange)(HWND, int, int *, int *);
static BOOL (WINAPI *p_EnableScrollBar)(HWND, UINT, UINT);
static BOOL (WINAPI *p_ShowScrollBar)(HWND, int, BOOL);
static BOOL (WINAPI *p_GetScrollBarInfo)(HWND, LONG, SCROLLBARINFO *);
static HHOOK (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static LRESULT (WINAPI *p_SendMessageTimeoutW)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
static BOOL (WINAPI *p_SendNotifyMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_PostMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_PeekMessageW)(MSG *, HWND, UINT, UINT, UINT);
static LRESULT (WINAPI *p_DispatchMessageW)(const MSG *);
static BOOL (WINAPI *p_SymInitializeW)(HANDLE, const WCHAR *, BOOL);
static BOOL (WINAPI *p_SymCleanup)(HANDLE);
static BOOL (WINAPI *p_SymSetSearchPathW)(HANDLE, const WCHAR *);
static BOOL (WINAPI *p_SymGetSearchPathW)(HANDLE, WCHAR *, DWORD);
static DWORD (WINAPI *p_UnDecorateSymbolName)(const char *, char *, DWORD, DWORD);
static BOOL (WINAPI *p_MakeSureDirectoryPathExists)(const char *);
static IMAGE_NT_HEADERS *(WINAPI *p_ImageNtHeader)(void *);
static void *(WINAPI *p_ImageRvaToVa)(IMAGE_NT_HEADERS *, void *, ULONG, IMAGE_SECTION_HEADER **);

#define W1_NAMES 8
#define W1_MSG (WM_USER + 0x40)
static WCHAR w1_long255[256], w1_long256[257];
static const WCHAR *w1_name[W1_NAMES];

static struct {
    HWND wnd, sbc;
    ATOM gat[W1_NAMES], lat[W1_NAMES];
    void *rtl;
    USHORT ratom[4];
    HCRYPTPROV aes, full;
    HCRYPTKEY key[3], rsa;
    BYTE ct[3][80];
    DWORD ctn[3];
    HANDLE srv, cli, port;
    int msgmode, issued[5], assoc, pipe_seq;
    HHOOK hook;
    int hook_n, hook_code, hook_from, hook_who;
    UINT hook_msg;
    WPARAM hook_wp;
    LPARAM hook_lp;
    LRESULT hook_lr;
    int cls_nc, sym;
    char tmp[MAX_PATH];
} W1;
/* Kernel-written I/O state stays in statics so a pending operation never outlives its OVERLAPPED. */
static OVERLAPPED w1_ov[5];
static BYTE w1_buf[5][6144];

static const char *const kW1Cls[6] = { "ScrollBar", "Button", "Edit", "Static", "ListBox", "ComboBox" };

static LRESULT CALLBACK w1_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m >= W1_MSG && m <= W1_MSG + 3) return (LRESULT)(w * 3 + (m - W1_MSG));
    return p_DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK w1_cls_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCCREATE) W1.cls_nc++;
    return p_DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK w1_hook_proc(int code, WPARAM w, LPARAM l)
{
    const CWPRETSTRUCT *r = (const CWPRETSTRUCT *)l;
    if (code >= 0 && r && (r->hwnd == W1.wnd || r->hwnd == W1.sbc) &&
        ((r->message >= W1_MSG && r->message <= W1_MSG + 3) || r->message == SBM_GETPOS)) {
        W1.hook_n++;
        W1.hook_code = code;
        W1.hook_from = w != 0;
        W1.hook_who = r->hwnd == W1.wnd ? 1 : 2;
        W1.hook_msg = r->message;
        W1.hook_wp = r->wParam;
        W1.hook_lp = r->lParam;
        W1.hook_lr = r->lResult;
    }
    return p_CallNextHookEx(NULL, code, w, l);
}

static int w1_name_slot(int i) { return i == 1 ? 0 : i; } /* names 0 and 1 differ only in case */

/* Kind and usage count of a global atom: integer atoms print their value, string atoms never do. */
static void w1_atom_desc(ATOM at, char *o, size_t on)
{
    union { struct { USHORT use, flags, nlen; WCHAR name[300]; } b; BYTE raw[640]; } u;
    ULONG rl = 0;
    char nm[48];
    if (!at) { snprintf(o, on, "0"); return; }
    if (at < 0xC000) { snprintf(o, on, "i%u", (unsigned)at); return; }
    memset(&u, 0, sizeof(u));
    SW_NTSTATUS st = p_NtQueryInformationAtom ? p_NtQueryInformationAtom(at, 0, &u, sizeof(u), &rl) : -1;
    if (st < 0) { snprintf(o, on, "s,q%08lX", H(st)); return; }
    w2a(u.b.name, 20, nm, sizeof(nm));
    snprintf(o, on, "s,u%u,f%u,n%u,%s#%08X", u.b.use, u.b.flags, u.b.nlen, nm,
             (unsigned)afnv(u.b.name, u.b.nlen < 600 ? u.b.nlen : 600));
}

/* Deletes own global atoms until the name is gone (start and end of the domain). */
static void w1_purge(void)
{
    for (int i = 0; i < W1_NAMES; i++) {
        for (int n = 0; n < 64; n++) {
            ATOM at = p_GlobalFindAtomW(w1_name[i]);
            if (!at || at < 0xC000) break;
            p_GlobalDeleteAtom(at);
        }
    }
}

static void w1_rtl_desc(USHORT at, char *o, size_t on)
{
    WCHAR nb[300];
    ULONG ref = 77, pin = 77, len = sizeof(nb) - 2;
    char nm[24];
    memset(nb, 0, sizeof(nb));
    SW_NTSTATUS st = W1.rtl ? p_RtlQueryAtomInAtomTable(W1.rtl, at, &ref, &pin, nb, &len) : -1;
    w2a(nb, 12, nm, sizeof(nm));
    if (st < 0) snprintf(o, on, "q%08lX", H(st));
    else snprintf(o, on, "r%lu,p%lu,l%lu,%s", H(ref), H(pin), H(len), nm);
}

static void w1_lf(const LOGFONTW *lf, char *o, size_t on)
{
    char f[40];
    w2a(lf->lfFaceName, 32, f, sizeof(f));
    snprintf(o, on, "h%ld,w%ld,c%u,q%u,%s", (long)lf->lfHeight, (long)lf->lfWeight, lf->lfCharSet, lf->lfQuality, f);
}

/* Reads one SPI_GET* action into a 0xCD-filled buffer and describes what came back. */
static void w1_spi(int dpi_api, UINT act, UINT uip, UINT cb, UINT dpi, char *o, size_t on)
{
    union { NONCLIENTMETRICSW ncm; ICONMETRICSW im; LOGFONTW lf; int i; BYTE b[1024]; } u;
    char s1[260], s2[96];
    memset(&u, 0xCD, sizeof(u));
    if (act == SPI_GETNONCLIENTMETRICS) u.ncm.cbSize = cb;
    else if (act == SPI_GETICONMETRICS) u.im.cbSize = cb;
    SetLastError(0);
    BOOL r = dpi_api ? p_SystemParametersInfoForDpi(act, uip, &u, 0, dpi) : p_SystemParametersInfoW(act, uip, &u, 0);
    DWORD e = r ? 0 : GetLastError();
    if (!r) snprintf(s1, sizeof(s1), "-");
    else if (act == SPI_GETNONCLIENTMETRICS) {
        w1_lf(&u.ncm.lfMessageFont, s2, sizeof(s2));
        snprintf(s1, sizeof(s1), "cb%u,b%d,sw%d,sh%d,cw%d,ch%d,sm%d,mh%d,pb%d,cf%ld|%s", u.ncm.cbSize, u.ncm.iBorderWidth, u.ncm.iScrollWidth,
                 u.ncm.iScrollHeight, u.ncm.iCaptionWidth, u.ncm.iCaptionHeight, u.ncm.iSmCaptionHeight, u.ncm.iMenuHeight,
                 cb >= sizeof(NONCLIENTMETRICSW) ? u.ncm.iPaddedBorderWidth : -1, (long)u.ncm.lfCaptionFont.lfHeight, s2);
    } else if (act == SPI_GETICONMETRICS) {
        w1_lf(&u.im.lfFont, s2, sizeof(s2));
        snprintf(s1, sizeof(s1), "cb%u,hs%d,vs%d,tw%d|%s", u.im.cbSize, u.im.iHorzSpacing, u.im.iVertSpacing, u.im.iTitleWrap, s2);
    } else if (act == SPI_GETICONTITLELOGFONT) w1_lf(&u.lf, s1, sizeof(s1));
    else snprintf(s1, sizeof(s1), "v%d", u.i);
    snprintf(o, on, "%d,e%lu:%.170s", r, H(e), s1);
}

static const BYTE kW1Iv[16] = { 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };

static HCRYPTPROV w1_prov(int k) { return k == 0 ? W1.aes : W1.full; }

/* Imports a fixed plaintext key into slot k (AES-128, 3DES, RC4-128); key bytes come from seed. */
static BOOL w1_import(int k, uint32_t seed, DWORD flags, DWORD *err)
{
    static const ALG_ID kAlg[3] = { CALG_AES_128, CALG_3DES, CALG_RC4 };
    static const DWORD kLen[3] = { 16, 24, 16 };
    struct { BLOBHEADER h; DWORD n; BYTE k[32]; } blob;
    memset(&blob, 0, sizeof(blob));
    blob.h.bType = PLAINTEXTKEYBLOB;
    blob.h.bVersion = CUR_BLOB_VERSION;
    blob.h.aiKeyAlg = kAlg[k];
    blob.n = kLen[k];
    for (DWORD i = 0; i < blob.n; i++) blob.k[i] = (BYTE)(seed * 7u + i * 13u + 1u);
    if (W1.key[k]) { p_CryptDestroyKey(W1.key[k]); W1.key[k] = 0; }
    W1.ctn[k] = 0;
    SetLastError(0);
    BOOL r = w1_prov(k) && p_CryptImportKey(w1_prov(k), (const BYTE *)&blob, sizeof(BLOBHEADER) + 4 + blob.n, 0, flags, &W1.key[k]);
    *err = r ? 0 : GetLastError();
    if (!r) W1.key[k] = 0;
    return r;
}

static void w1_keyparams(HCRYPTKEY key, char *o, size_t on)
{
    static const DWORD kP[5] = { KP_ALGID, KP_KEYLEN, KP_BLOCKLEN, KP_MODE, KP_PADDING };
    size_t k = 0;
    o[0] = 0;
    for (int i = 0; i < 5 && k + 16 < on; i++) {
        DWORD v = 0xCDCDCDCDu, n = 4;
        BOOL r = p_CryptGetKeyParam(key, kP[i], (BYTE *)&v, &n, 0);
        k += (size_t)snprintf(o + k, on - k, "%s%s%lX", i ? "," : "", r ? "" : "e", H(r ? v : GetLastError()));
    }
}

static int w1_pending(int i) { return W1.issued[i] && !HasOverlappedIoCompleted(&w1_ov[i]); }
static HANDLE w1_ovh(int i) { return i < 3 ? W1.srv : W1.cli; }

/* Cancels and waits out an operation still pending on OVERLAPPED i (the wait cannot block after CancelIoEx). */
static void w1_settle(int i)
{
    DWORD n;
    if (w1_pending(i) && w1_ovh(i)) {
        p_CancelIoEx(w1_ovh(i), &w1_ov[i]);
        p_GetOverlappedResult(w1_ovh(i), &w1_ov[i], &n, TRUE);
    }
    W1.issued[i] = 0;
}

static void w1_pipe_close(void)
{
    for (int i = 0; i < 5; i++) w1_settle(i);
    if (W1.cli) CloseHandle(W1.cli);
    if (W1.srv) CloseHandle(W1.srv);
    if (W1.port) CloseHandle(W1.port);
    W1.cli = W1.srv = W1.port = NULL;
    W1.assoc = 0;
}

/* status / bytes / event / HasOverlappedIoCompleted of OVERLAPPED i */
static void w1_ovdesc(int i, char *o, size_t on)
{
    if (!W1.issued[i]) { snprintf(o, on, "-"); return; }
    snprintf(o, on, "%08lX,%lu,ev%lu,c%d", H(w1_ov[i].Internal), H(w1_ov[i].InternalHigh), H(WaitForSingleObject(w1_ov[i].hEvent, 0)),
             HasOverlappedIoCompleted(&w1_ov[i]) ? 1 : 0);
}

static void w1_prep(int i, int preset)
{
    HANDLE ev = w1_ov[i].hEvent;
    memset(&w1_ov[i], 0, sizeof(w1_ov[i]));
    w1_ov[i].hEvent = ev;
    if (preset) SetEvent(ev); else ResetEvent(ev);
    W1.issued[i] = 1;
}

static HANDLE w1_open_client(DWORD *err)
{
    WCHAR nm[64];
    swprintf(nm, 64, L"\\\\.\\pipe\\sw91_%lu_%d", H(GetCurrentProcessId()), W1.pipe_seq);
    SetLastError(0);
    HANDLE h = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    *err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (W1.msgmode) {
        DWORD m = PIPE_READMODE_MESSAGE;
        p_SetNamedPipeHandleState(h, &m, NULL, NULL);
    }
    return h;
}

static void w1_hook_desc(int before, char *o, size_t on)
{
    snprintf(o, on, "hk%d:n%d,c%d,f%d,w%d,m%lX,%lu,%lu,%ld", W1.hook != NULL, W1.hook_n - before, W1.hook_code, W1.hook_from, W1.hook_who,
             H(W1.hook_msg), H((DWORD)W1.hook_wp), H((DWORD)W1.hook_lp), (long)W1.hook_lr);
}

static const char *const kW1Undname[10] = {
    "?func@@YAHH@Z", "??0Klass@@QAE@XZ", "?method@Klass@ns@@QEAAXPEBD_K@Z", "??_GKlass@@UAEPAXI@Z", "?x@@3HA", "_main", "?bad",
    "??$tmpl@H$0A@@@YAXXZ", "?f@@YA?AV?$vector@HV?$allocator@H@std@@@std@@XZ", "",
};

static void w1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[200], s3[64];
    BOOL r = 7;
    DWORD e = 0;
    (void)b;
    if (op == 0) {
        static const DWORD kFl[4] = { 0, ATOM_FLAG_GLOBAL, 1, 0x80000000u };
        int ni = (int)(a % W1_NAMES), ex = p_GlobalAddAtomExW && (c & 1);
        DWORD fl = kFl[(c >> 1) % 4];
        SetLastError(0);
        ATOM at = ex ? p_GlobalAddAtomExW(w1_name[ni], fl) : p_GlobalAddAtomW(w1_name[ni]);
        e = at ? 0 : GetLastError();
        int same = at && W1.gat[w1_name_slot(ni)] == at;
        if (at) W1.gat[w1_name_slot(ni)] = at;
        w1_atom_desc(at, s1, sizeof(s1));
        snprintf(v, vn, "gadd:n%d,x%d,%lX:e%lu,same%d:%s", ni, ex, H(ex ? fl : 0), H(e), same, s1);
    } else if (op == 1) {
        int ni = (int)(a % W1_NAMES);
        SetLastError(0);
        ATOM at = p_GlobalFindAtomW(w1_name[ni]);
        e = at ? 0 : GetLastError();
        w1_atom_desc(at, s1, sizeof(s1));
        snprintf(v, vn, "gfind:n%d:e%lu,own%d:%s", ni, H(e), at && at == W1.gat[w1_name_slot(ni)], s1);
    } else if (op == 2) {
        static const int kN[5] = { 0, 1, 4, 16, 300 };
        int ni = (int)(a % W1_NAMES), k = (int)(c % 4), n = kN[(c >> 2) % 5];
        WCHAR nb[300];
        ATOM at = k == 0 ? W1.gat[w1_name_slot(ni)] : k == 1 ? 123 : k == 2 ? 0 : 0xBFFF;
        if (k == 0 && at && p_GlobalFindAtomW(w1_name[ni]) != at) at = 0; /* stale: never read a foreign atom */
        for (int i = 0; i < 300; i++) nb[i] = 'Z';
        SetLastError(0);
        UINT ret = p_GlobalGetAtomNameW(at, nb, n);
        e = ret ? 0 : GetLastError();
        w2a(nb, n < 24 ? (size_t)n : 24, s1, sizeof(s1));
        snprintf(v, vn, "gname:n%d,k%d,b%d:%u,e%lu:%s#%08X", ni, k, n, ret, H(e), s1, (unsigned)afnv(nb, (size_t)(n < 300 ? n : 300) * 2));
    } else if (op == 3) {
        int ni = (int)(a % W1_NAMES), k = (int)(c % 3);
        ATOM at = k == 0 ? W1.gat[w1_name_slot(ni)] : k == 1 ? 123 : 0;
        if (k == 0 && at >= 0xC000 && p_GlobalFindAtomW(w1_name[ni]) != at) at = 0;
        SetLastError(0);
        ATOM ret = p_GlobalDeleteAtom(at);
        e = GetLastError();
        ATOM now = p_GlobalFindAtomW(w1_name[ni]);
        w1_atom_desc(now, s1, sizeof(s1));
        snprintf(v, vn, "gdel:n%d,k%d:%s,e%lu:%s", ni, k, ret == 0 ? "ok" : ret == at ? "self" : "other", H(e), s1);
    } else if (op == 4) {
        static const int kN[4] = { 0, 3, 8, 300 };
        int ni = (int)(a % W1_NAMES), k = (int)(c % 4), sl = w1_name_slot(ni);
        WCHAR nb[300];
        ATOM at = 0;
        UINT ret = 0;
        memset(nb, 0, sizeof(nb));
        SetLastError(0);
        if (k == 0) { at = p_AddAtomW(w1_name[ni]); if (at) W1.lat[sl] = at; }
        else if (k == 1) at = p_FindAtomW(w1_name[ni]);
        else if (k == 2) ret = p_GetAtomNameW(W1.lat[sl] ? W1.lat[sl] : 123, nb, kN[(c >> 2) % 4]);
        else { at = p_DeleteAtom(W1.lat[sl]); ret = at == 0; }
        e = GetLastError();
        w2a(nb, 24, s1, sizeof(s1));
        snprintf(v, vn, "latom:n%d,k%d:%s,own%d,%u,e%lu:%s", ni, k, !at ? "0" : at < 0xC000 ? "i" : "s", at && at == W1.lat[sl], ret,
                 H(ret || at ? 0 : e), s1);
        if (k == 3 && W1.lat[sl] && !p_FindAtomW(w1_name[ni])) W1.lat[sl] = 0;
    } else if (op == 5) {
        int ni = (int)(a % W1_NAMES), sl = (int)(b % 4), k = (int)(c % 6);
        USHORT at = 0;
        SW_NTSTATUS st = 0;
        if (!p_RtlCreateAtomTable) { snprintf(v, vn, "rtl:noapi"); return; }
        if (!W1.rtl) { st = p_RtlCreateAtomTable((c & 0x40) ? 0 : 37, &W1.rtl); if (st < 0) W1.rtl = NULL; }
        if (!W1.rtl) { snprintf(v, vn, "rtl:create%08lX", H(st)); return; }
        if (k == 0) { st = p_RtlAddAtomToAtomTable(W1.rtl, w1_name[ni], &at); if (st >= 0) W1.ratom[sl] = at; }
        else if (k == 1) st = p_RtlLookupAtomInAtomTable(W1.rtl, w1_name[ni], &at);
        else if (k == 2) st = p_RtlPinAtomInAtomTable(W1.rtl, W1.ratom[sl]);
        else if (k == 3) st = p_RtlDeleteAtomFromAtomTable(W1.rtl, W1.ratom[sl]);
        else if (k == 4) st = p_RtlEmptyAtomTable(W1.rtl, (BOOLEAN)(d & 1));
        else {
            WCHAR nb[8];
            ULONG len = (d & 2) ? 4 : 0, ref = 77, pin = 77;
            st = p_RtlQueryAtomInAtomTable(W1.rtl, W1.ratom[sl], &ref, &pin, (d & 4) ? NULL : nb, &len);
            snprintf(v, vn, "rtlqs:s%d,l%lu,%d:%08lX:%lu,%lu,%lu", sl, H((d & 2) ? 4 : 0), (d & 4) != 0, H(st), H(ref), H(pin), H(len));
            return;
        }
        w1_rtl_desc(k == 1 || k == 0 ? at : W1.ratom[sl], s1, sizeof(s1));
        snprintf(v, vn, "rtl:n%d,s%d,k%d:%08lX,%X:%s", ni, sl, k, H(st), (unsigned)(k <= 1 ? at : W1.ratom[sl]), s1);
    } else if (op == 6) {
        static const UINT kAct[7] = { SPI_GETNONCLIENTMETRICS, SPI_GETICONTITLELOGFONT, SPI_GETBORDER, SPI_GETICONMETRICS,
                                      SPI_GETFOCUSBORDERWIDTH, SPI_GETWHEELSCROLLLINES, 0xFFFF };
        static const int kCb[4] = { 0, -4, 4, -1000 };
        UINT act = kAct[c % 7];
        UINT base = act == SPI_GETNONCLIENTMETRICS ? sizeof(NONCLIENTMETRICSW) : act == SPI_GETICONMETRICS ? sizeof(ICONMETRICSW)
                  : act == SPI_GETICONTITLELOGFONT ? sizeof(LOGFONTW) : 4;
        int dv = kCb[(c >> 3) % 4];
        UINT cb = dv == -1000 ? 0 : base + (UINT)dv;
        UINT uip = (d & 3) == 3 ? 0 : (d & 3) == 2 ? 1 : cb;
        w1_spi(0, act, uip, cb, 0, s1, sizeof(s1));
        snprintf(v, vn, "spi:%X,cb%d,u%lu:%s", act, dv, H(d & 3), s1);
    } else if (op == 7) {
        static const UINT kAct[4] = { SPI_GETNONCLIENTMETRICS, SPI_GETICONTITLELOGFONT, SPI_GETICONMETRICS, SPI_GETBORDER };
        static const UINT kDpi[8] = { 96, 120, 144, 192, 0, 48, 1000, 0xFFFFFFFFu };
        UINT act = kAct[c % 4];
        UINT cb = act == SPI_GETNONCLIENTMETRICS ? sizeof(NONCLIENTMETRICSW) : act == SPI_GETICONMETRICS ? sizeof(ICONMETRICSW)
                : act == SPI_GETICONTITLELOGFONT ? sizeof(LOGFONTW) : 4;
        if ((d & 7) == 7) cb -= 4;
        if (!p_SystemParametersInfoForDpi) { snprintf(v, vn, "spidpi:noapi"); return; }
        w1_spi(1, act, cb, cb, kDpi[(c >> 2) % 8], s1, sizeof(s1));
        snprintf(v, vn, "spidpi:%X,%lu,s%d:%s", act, H(kDpi[(c >> 2) % 8]), (d & 7) == 7, s1);
    } else if (op == 8) {
        int k = (int)(a % 3);
        DWORD fl = (d & 1) ? CRYPT_EXPORTABLE : 0;
        BYTE blob[128];
        DWORD bn = (d & 2) ? 8 : sizeof(blob), e2 = 0;
        r = w1_import(k, c, fl, &e);
        BOOL x = 7;
        s1[0] = 0;
        if (r) {
            w1_keyparams(W1.key[k], s1, sizeof(s1));
            SetLastError(0);
            x = p_CryptExportKey(W1.key[k], 0, PLAINTEXTKEYBLOB, 0, (d & 4) ? NULL : blob, &bn);
            e2 = x ? 0 : GetLastError();
        }
        snprintf(v, vn, "kimp:k%d,x%d:%d,e%lX:%s:exp%d,e%lX,%lu#%08X", k, fl != 0, r, H(e), s1, x, H(e2), H(bn),
                 (unsigned)(x && !(d & 4) ? afnv(blob, bn < sizeof(blob) ? bn : sizeof(blob)) : 0));
    } else if (op == 9) {
        static const DWORD kLen[8] = { 0, 1, 7, 8, 15, 16, 17, 33 };
        int k = (int)(a % 3);
        DWORD n = kLen[c % 8], len = n, cap = (d & 3) == 0 ? n : (d & 3) == 1 ? ((n + 16) & ~15u) : 80;
        BOOL fin = (d & 8) == 0;
        BYTE buf[96];
        if (!W1.key[k]) w1_import(k, 5, CRYPT_EXPORTABLE, &e);
        for (DWORD i = 0; i < sizeof(buf); i++) buf[i] = (BYTE)('a' + i % 26);
        SetLastError(0);
        r = W1.key[k] && p_CryptEncrypt(W1.key[k], 0, fin, 0, buf, &len, cap);
        e = r ? 0 : GetLastError();
        if (r && len <= sizeof(W1.ct[k])) { memcpy(W1.ct[k], buf, len); W1.ctn[k] = len; }
        snprintf(v, vn, "enc:k%d,n%lu,cap%lu,f%d:%d,e%lX,len%lu#%08X", k, H(n), H(cap), fin, r, H(e), H(len),
                 (unsigned)(r ? afnv(buf, len < sizeof(buf) ? len : sizeof(buf)) : 0));
    } else if (op == 10) {
        int k = (int)(a % 3), how = (int)(c % 5);
        BYTE buf[96];
        DWORD len = W1.ctn[k];
        memset(buf, 0xEE, sizeof(buf));
        memcpy(buf, W1.ct[k], W1.ctn[k]);
        if (how == 1 && len) buf[len - 1] ^= 0x5A;   /* corrupts the padding block */
        else if (how == 2 && len) len--;            /* not a block multiple */
        else if (how == 3) len = 0;
        else if (how == 4 && len >= 16) buf[0] ^= 1; /* first block only */
        DWORD in = len;
        SetLastError(0);
        r = W1.key[k] && p_CryptDecrypt(W1.key[k], 0, (d & 8) == 0, 0, buf, &len);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "dec:k%d,h%d,in%lu,f%d:%d,e%lX,len%lu#%08X", k, how, H(in), (d & 8) == 0, r, H(e), H(len),
                 (unsigned)afnv(buf, len < sizeof(buf) ? len : sizeof(buf)));
    } else if (op == 11) {
        static const DWORD kMode[6] = { CRYPT_MODE_CBC, CRYPT_MODE_ECB, CRYPT_MODE_OFB, CRYPT_MODE_CFB, CRYPT_MODE_CTS, 99 };
        static const DWORD kPad[4] = { PKCS5_PADDING, RANDOM_PADDING, ZERO_PADDING, 7 };
        static const DWORD kBits[3] = { 8, 0, 128 };
        static const DWORD kGet[6] = { KP_MODE, KP_PADDING, KP_IV, KP_MODE_BITS, KP_BLOCKLEN, KP_EFFECTIVE_KEYLEN };
        int k = (int)(a % 3), sk = (int)(c % 4);
        DWORD val = 0, prm = 0;
        if (!W1.key[k]) w1_import(k, 9, 0, &e);
        if (sk == 0) { prm = KP_MODE; val = kMode[(c >> 2) % 6]; }
        else if (sk == 1) { prm = KP_PADDING; val = kPad[(c >> 2) % 4]; }
        else if (sk == 2) prm = KP_IV;
        else { prm = KP_MODE_BITS; val = kBits[(c >> 2) % 3]; }
        SetLastError(0);
        r = W1.key[k] && p_CryptSetKeyParam(W1.key[k], prm, prm == KP_IV ? kW1Iv : (const BYTE *)&val, 0);
        e = r ? 0 : GetLastError();
        BYTE gb[32];
        DWORD gp = kGet[(d >> 2) % 6], gn = (d & 3) == 3 ? 2 : sizeof(gb), e2;
        memset(gb, 0xCD, sizeof(gb));
        SetLastError(0);
        BOOL g = W1.key[k] && p_CryptGetKeyParam(W1.key[k], gp, (d & 3) == 2 ? NULL : gb, &gn, 0);
        e2 = g ? 0 : GetLastError();
        snprintf(v, vn, "kparam:k%d,p%lu=%lX:%d,e%lX:get%lu:%d,e%lX,%lu#%08X", k, H(prm), H(val), r, H(e), H(gp), g, H(e2), H(gn),
                 (unsigned)(g && (d & 3) != 2 ? afnv(gb, gn < sizeof(gb) ? gn : sizeof(gb)) : 0));
    } else if (op == 12) {
        static const BYTE *const kCt[5] = { kRsaCt_good, kRsaCt_oaep, kRsaCt_nosep, kRsaCt_type1, kRsaCt_short };
        int sk = (int)(c % 4);
        if (!W1.rsa || (d & 0x30) == 0x30) {
            if (W1.rsa) p_CryptDestroyKey(W1.rsa);
            W1.rsa = 0;
            SetLastError(0);
            if (!W1.aes || !p_CryptImportKey(W1.aes, kRsaBlob, sizeof(kRsaBlob), 0, (d & 0x40) ? CRYPT_EXPORTABLE : 0, &W1.rsa)) {
                e = GetLastError();
                W1.rsa = 0;
                snprintf(v, vn, "rsa:import:e%lX", H(e));
                return;
            }
        }
        if (sk == 0) {
            int ci = (int)(a % 5);
            BYTE buf[64];
            DWORD len = (d & 1) ? 63 : 64, fl = (d & 2) ? CRYPT_OAEP : 0;
            memcpy(buf, kCt[ci], 64);
            SetLastError(0);
            r = p_CryptDecrypt(W1.rsa, 0, TRUE, fl, buf, &len);
            e = r ? 0 : GetLastError();
            for (DWORD i = 0; i < 24; i++) s1[i] = r && i < len && buf[i] >= 0x20 && buf[i] < 0x7F ? (char)buf[i] : (r && i < len ? '?' : 0);
            s1[24] = 0;
            snprintf(v, vn, "rsadec:c%d,l%d,o%d:%d,e%lX,len%lu:%s", ci, (d & 1) ? 63 : 64, fl != 0, r, H(e), H(len), s1);
        } else if (sk == 1) {
            BYTE buf[80];
            DWORD n = 1 + a % 60, len = n, cap = (d & 1) ? 32 : 80, fl = (d & 2) ? CRYPT_OAEP : 0;
            for (DWORD i = 0; i < n; i++) buf[i] = (BYTE)('A' + i % 26);
            SetLastError(0);
            r = p_CryptEncrypt(W1.rsa, 0, TRUE, fl, buf, &len, cap);
            e = r ? 0 : GetLastError();
            DWORD len2 = len, e2 = 0;
            BOOL rt = 7;
            if (r) {
                SetLastError(0);
                rt = p_CryptDecrypt(W1.rsa, 0, TRUE, fl, buf, &len2);
                e2 = rt ? 0 : GetLastError();
                rt = rt && len2 == n;
                for (DWORD i = 0; rt && i < n; i++) rt = buf[i] == (BYTE)('A' + i % 26);
            }
            snprintf(v, vn, "rsaenc:n%lu,cap%lu,o%d:%d,e%lX,len%lu:rt%d,e%lX", H(n), H(cap), fl != 0, r, H(e), H(len), rt, H(e2));
        } else if (sk == 2) {
            BYTE blob[400];
            DWORD t = (d & 1) ? PRIVATEKEYBLOB : PUBLICKEYBLOB, bn = (d & 2) ? 16 : sizeof(blob);
            SetLastError(0);
            r = p_CryptExportKey(W1.rsa, 0, t, 0, (d & 4) ? NULL : blob, &bn);
            e = r ? 0 : GetLastError();
            snprintf(v, vn, "rsaexp:t%lu,b%d,n%d:%d,e%lX,%lu#%08X", H(t), (d & 2) != 0, (d & 4) != 0, r, H(e), H(bn),
                     (unsigned)(r && !(d & 4) ? afnv(blob, bn < sizeof(blob) ? bn : sizeof(blob)) : 0));
        } else {
            w1_keyparams(W1.rsa, s1, sizeof(s1));
            DWORD perm = 0xCDCD, pn = 4;
            r = p_CryptGetKeyParam(W1.rsa, KP_PERMISSIONS, (BYTE *)&perm, &pn, 0);
            snprintf(v, vn, "rsaparm:%s:perm%d,%lX", s1, r, H(r ? perm : 0));
        }
    } else if (op == 13) {
        WCHAR nm[64];
        DWORD om = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | ((c & 2) ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
        DWORD bufsz = (c & 4) ? 0 : 4096, ec = 0;
        w1_pipe_close();
        W1.pipe_seq++;
        W1.msgmode = (int)(c & 1);
        swprintf(nm, 64, L"\\\\.\\pipe\\sw91_%lu_%d", H(GetCurrentProcessId()), W1.pipe_seq);
        SetLastError(0);
        W1.srv = p_CreateNamedPipeW(nm, om, W1.msgmode ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : PIPE_TYPE_BYTE, 1, bufsz, bufsz, 0, NULL);
        e = W1.srv == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        if (W1.srv == INVALID_HANDLE_VALUE) { W1.srv = NULL; snprintf(v, vn, "pnew:m%d:e%lu", W1.msgmode, H(e)); return; }
        if (c & 8) W1.cli = w1_open_client(&ec); /* the client arrives before ConnectNamedPipe */
        w1_prep(0, (int)(d & 1));
        SetLastError(0);
        r = p_ConnectNamedPipe(W1.srv, &w1_ov[0]);
        e = r ? 0 : GetLastError();
        if (!r && e != ERROR_IO_PENDING) W1.issued[0] = 0;
        w1_ovdesc(0, s1, sizeof(s1));
        if ((d & 2) && !W1.cli) W1.cli = w1_open_client(&ec);
        w1_ovdesc(0, s2, sizeof(s2));
        snprintf(v, vn, "pnew:m%d,b%lu,early%d,pre%d:%d,e%lu:%s:cli%d,e%lu:%s", W1.msgmode, H(bufsz), (c & 8) != 0, (int)(d & 1), r, H(e), s1,
                 W1.cli != NULL, H(ec), s2);
    } else if (op == 14) {
        DWORD ec = 0, n = 0xCDCD;
        if (!W1.srv) { snprintf(v, vn, "pcli:nosrv"); return; }
        if (W1.cli && (c & 1)) {
            HANDLE h2 = w1_open_client(&ec); /* the only instance is taken */
            if (h2) CloseHandle(h2);
            snprintf(v, vn, "pcli2:%d,e%lu", h2 != NULL, H(ec));
            return;
        }
        if (!W1.cli) W1.cli = w1_open_client(&ec);
        w1_ovdesc(0, s1, sizeof(s1));
        SetLastError(0);
        r = W1.issued[0] ? p_GetOverlappedResult(W1.srv, &w1_ov[0], &n, FALSE) : 9;
        e = r == TRUE || r == 9 ? 0 : GetLastError();
        snprintf(v, vn, "pcli:%d,e%lu:%s:gor%d,e%lu,%lu", W1.cli != NULL, H(ec), s1, r, H(e), H(r == TRUE ? n : 0));
    } else if (op == 15) {
        static const DWORD kN[6] = { 0, 1, 13, 512, 4096, 6000 };
        int cs = (int)(a & 1), i = cs ? 4 : 2;
        HANDLE h = cs ? W1.cli : W1.srv;
        DWORD n = kN[(c >> 1) % 6], got = 0xCDCD;
        if (!h) { snprintf(v, vn, "pwr:c%d:noh", cs); return; }
        if (w1_pending(i)) { w1_ovdesc(i, s1, sizeof(s1)); snprintf(v, vn, "pwr:c%d:busy:%s", cs, s1); return; }
        w1_prep(i, (int)(c & 1));
        for (DWORD j = 0; j < n; j++) w1_buf[i][j] = (BYTE)(j * 7 + (DWORD)cs);
        SetLastError(0);
        r = WriteFile(h, w1_buf[i], n, NULL, &w1_ov[i]);
        e = r ? 0 : GetLastError();
        if (!r && e != ERROR_IO_PENDING) W1.issued[i] = 0;
        w1_ovdesc(i, s1, sizeof(s1));
        BOOL g = W1.issued[i] ? p_GetOverlappedResult(h, &w1_ov[i], &got, FALSE) : 9;
        DWORD e2 = g == TRUE || g == 9 ? 0 : GetLastError();
        w1_ovdesc(cs ? 1 : 3, s2, sizeof(s2));
        snprintf(v, vn, "pwr:c%d,n%lu,pre%d:%d,e%lu:%s:gor%d,e%lu,%lu:peer%s", cs, H(n), (int)(c & 1), r, H(e), s1, g, H(e2),
                 H(g == TRUE ? got : 0), s2);
    } else if (op == 16) {
        static const DWORD kN[5] = { 0, 1, 8, 64, 6144 };
        int cs = (int)(a & 1), i = cs ? 3 : 1;
        HANDLE h = cs ? W1.cli : W1.srv;
        DWORD n = kN[(c >> 1) % 5], avail = 0xCDCD, left = 0xCDCD;
        if (!h) { snprintf(v, vn, "prd:c%d:noh", cs); return; }
        if (w1_pending(i)) { w1_ovdesc(i, s1, sizeof(s1)); snprintf(v, vn, "prd:c%d:busy:%s", cs, s1); return; }
        BOOL pk = p_PeekNamedPipe(h, NULL, 0, NULL, &avail, &left);
        DWORD pe = pk ? 0 : GetLastError();
        w1_prep(i, (int)(c & 1));
        memset(w1_buf[i], 0, sizeof(w1_buf[i]));
        SetLastError(0);
        r = ReadFile(h, w1_buf[i], n, NULL, &w1_ov[i]);
        e = r ? 0 : GetLastError();
        if (!r && e != ERROR_IO_PENDING && e != ERROR_MORE_DATA) W1.issued[i] = 0;
        w1_ovdesc(i, s1, sizeof(s1));
        DWORD got = W1.issued[i] && HasOverlappedIoCompleted(&w1_ov[i]) ? (DWORD)w1_ov[i].InternalHigh : 0;
        snprintf(v, vn, "prd:c%d,n%lu,pre%d:peek%d,e%lu,%lu,%lu:%d,e%lu:%s#%08X", cs, H(n), (int)(c & 1), pk, H(pe), H(pk ? avail : 0),
                 H(pk ? left : 0), r, H(e), s1, (unsigned)afnv(w1_buf[i], got < sizeof(w1_buf[i]) ? got : 0));
    } else if (op == 17) {
        int sk = (int)(c % 5), i = (int)(a % 5);
        HANDLE h = w1_ovh(i);
        DWORD n = 0xCDCD;
        if (!h) { snprintf(v, vn, "pctl:k%d,o%d:noh", sk, i); return; }
        if (sk == 0) {
            DWORD ms = (d & 1) ? 30 : 0;
            if (!p_GetOverlappedResultEx) { snprintf(v, vn, "pgorx:noapi"); return; }
            SetLastError(0);
            r = W1.issued[i] ? p_GetOverlappedResultEx(h, &w1_ov[i], &n, ms, FALSE) : 9;
            e = r == TRUE || r == 9 ? 0 : GetLastError();
            snprintf(v, vn, "pgorx:o%d,t%lu:%d,e%lu,%lu", i, H(ms), r, H(e), H(r == TRUE ? n : 0));
        } else if (sk == 1) {
            SetLastError(0);
            r = p_CancelIoEx(h, (d & 1) ? NULL : &w1_ov[i]);
            e = r ? 0 : GetLastError();
            BOOL g = 9;
            DWORD e2 = 0;
            if (W1.issued[i] && (r || HasOverlappedIoCompleted(&w1_ov[i]))) {
                SetLastError(0);
                g = p_GetOverlappedResult(h, &w1_ov[i], &n, TRUE);
                e2 = g ? 0 : GetLastError();
            }
            if (r && (d & 1)) for (int j = 0; j < 5; j++) if (w1_ovh(j) == h && j != i && w1_pending(j)) w1_settle(j);
            w1_ovdesc(i, s1, sizeof(s1));
            snprintf(v, vn, "pcancel:o%d,all%d:%d,e%lu:gor%d,e%lu:%s", i, (int)(d & 1), r, H(e), g, H(e2), s1);
        } else if (sk == 2) {
            SetLastError(0);
            r = W1.srv ? p_DisconnectNamedPipe(W1.srv) : 9;
            e = r == TRUE || r == 9 ? 0 : GetLastError();
            size_t k = 0;
            s1[0] = 0;
            for (int j = 0; j < 5 && k + 40 < sizeof(s1); j++) {
                w1_ovdesc(j, s3, sizeof(s3));
                k += (size_t)snprintf(s1 + k, sizeof(s1) - k, "%s%s", j ? "|" : "", s3);
            }
            snprintf(v, vn, "pdisc:%d,e%lu:%s", r, H(e), s1);
        } else if (sk == 3) {
            static const UCHAR kM[3] = { FILE_SKIP_COMPLETION_PORT_ON_SUCCESS, FILE_SKIP_SET_EVENT_ON_HANDLE,
                                         FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE };
            UCHAR m = kM[d % 3];
            DWORD e1 = 0, e3 = 0, qn = 0;
            BOOL sm = 9, w;
            if (!p_SetFileCompletionNotificationModes) { snprintf(v, vn, "pskip:noapi"); return; }
            if (!W1.port) W1.port = p_CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            if (!W1.assoc && W1.port) W1.assoc = p_CreateIoCompletionPort(W1.srv, W1.port, 0x91, 0) != NULL;
            SetLastError(0);
            sm = p_SetFileCompletionNotificationModes(W1.srv, m);
            e1 = sm ? 0 : GetLastError();
            if (w1_pending(2)) { w1_ovdesc(2, s1, sizeof(s1)); snprintf(v, vn, "pskip:m%u:%d,e%lu:busy:%s", m, sm, H(e1), s1); return; }
            w1_prep(2, 0);
            memcpy(w1_buf[2], "skip!", 5);
            SetLastError(0);
            w = WriteFile(W1.srv, w1_buf[2], 5, NULL, &w1_ov[2]);
            e3 = w ? 0 : GetLastError();
            if (!w && e3 != ERROR_IO_PENDING) W1.issued[2] = 0;
            w1_ovdesc(2, s1, sizeof(s1));
            for (int j = 0; j < 32 && W1.port; j++) {
                DWORD bytes;
                ULONG_PTR key;
                OVERLAPPED *po = NULL;
                if (!p_GetQueuedCompletionStatus(W1.port, &bytes, &key, &po, 0) && !po) break;
                qn++;
            }
            snprintf(v, vn, "pskip:m%u,as%d:%d,e%lu:wr%d,e%lu:%s:q%lu", m, W1.assoc, sm, H(e1), w, H(e3), s1, H(qn));
        } else {
            DWORD av[2] = { 0, 0 };
            BOOL pk0 = W1.srv && p_PeekNamedPipe(W1.srv, NULL, 0, NULL, &av[0], NULL);
            BOOL pk1 = W1.cli && p_PeekNamedPipe(W1.cli, NULL, 0, NULL, &av[1], NULL);
            size_t k = 0;
            s1[0] = 0;
            for (int j = 0; j < 5 && k + 40 < sizeof(s1); j++) {
                w1_ovdesc(j, s3, sizeof(s3));
                k += (size_t)snprintf(s1 + k, sizeof(s1) - k, "%s%s", j ? "|" : "", s3);
            }
            snprintf(v, vn, "pstate:%d,%lu,%d,%lu:%s", pk0, H(av[0]), pk1, H(av[1]), s1);
        }
    } else if (op == 18) {
        static const UINT kMask[9] = { SIF_RANGE, SIF_PAGE, SIF_POS, SIF_ALL, SIF_ALL | SIF_DISABLENOSCROLL, SIF_RANGE | SIF_POS,
                                       SIF_PAGE | SIF_POS, SIF_TRACKPOS | SIF_POS, 0 };
        static const int kMin[4] = { 0, -10, 5, 100 };
        static const int kMax[5] = { 100, 0, -5, 50, 0x7FFFFFFF };
        static const UINT kPage[5] = { 0, 1, 10, 200, 0xFFFFFFFFu };
        static const int kPos[6] = { 0, 50, -20, 95, 1000, -2147483647 - 1 };
        int bar = (int)(a % 3);
        HWND h = bar == 2 ? W1.sbc : W1.wnd;
        SCROLLINFO si, g;
        memset(&si, 0, sizeof(si));
        si.cbSize = (d & 0x100) ? 0 : sizeof(si);
        si.fMask = kMask[b % 9];
        si.nMin = kMin[c % 4];
        si.nMax = kMax[(c >> 2) % 5];
        si.nPage = kPage[(c >> 5) % 5];
        si.nPos = kPos[d % 6];
        si.nTrackPos = 33;
        SetLastError(0);
        int ret = p_SetScrollInfo(h, bar == 2 ? SB_CTL : bar, &si, FALSE);
        e = GetLastError();
        memset(&g, 0, sizeof(g));
        g.cbSize = sizeof(g);
        g.fMask = SIF_ALL;
        BOOL gr = p_GetScrollInfo(h, bar == 2 ? SB_CTL : bar, &g);
        snprintf(v, vn, "sset:b%d,m%X,cb%d,%d..%d,p%lu,%d:%d,e%lu:get%d:%d..%d,p%u,%d,t%d:st%lX", bar, si.fMask, si.cbSize != 0, si.nMin,
                 si.nMax, H(si.nPage), si.nPos, ret, H(e), gr, gr ? g.nMin : 0, gr ? g.nMax : 0, gr ? g.nPage : 0, gr ? g.nPos : 0,
                 gr ? g.nTrackPos : 0, H((DWORD)p_GetWindowLongW(W1.wnd, GWL_STYLE) & (WS_HSCROLL | WS_VSCROLL)));
    } else if (op == 19) {
        int bar = (int)(a % 4), sk = (int)(c % 6);
        HWND h = bar == 2 ? W1.sbc : W1.wnd;
        int sb = bar == 2 ? SB_CTL : bar;
        int mn = 7, mx = 7, ret = 0;
        SetLastError(0);
        if (sk == 0) ret = p_SetScrollPos(h, sb, (int)(d % 300) - 50, FALSE);
        else if (sk == 1) ret = p_SetScrollRange(h, sb, (int)(d % 40) - 10, (int)(d % 400) - 60, FALSE);
        else if (sk == 2) ret = p_GetScrollPos(h, sb);
        else if (sk == 3) { static const UINT kE[4] = { ESB_ENABLE_BOTH, ESB_DISABLE_LTUP, ESB_DISABLE_RTDN, ESB_DISABLE_BOTH };
                            ret = p_EnableScrollBar(h, (UINT)sb, kE[d % 4]); }
        else if (sk == 4) ret = p_ShowScrollBar(h, sb, (BOOL)(d & 1));
        else {
            SCROLLBARINFO sbi;
            memset(&sbi, 0, sizeof(sbi));
            sbi.cbSize = (d & 0x80) ? 8 : sizeof(sbi);
            ret = p_GetScrollBarInfo(h, bar == 2 ? OBJID_CLIENT : bar == 1 ? OBJID_VSCROLL : (LONG)OBJID_HSCROLL, &sbi);
            e = ret ? 0 : GetLastError();
            snprintf(v, vn, "sbinfo:b%d,cb%d:%d,e%lu:%lX,%lX,%lX,%lX,%lX,%lX", bar, (d & 0x80) == 0, ret, H(e), H(sbi.rgstate[0]), H(sbi.rgstate[1]),
                     H(sbi.rgstate[2]), H(sbi.rgstate[3]), H(sbi.rgstate[4]), H(sbi.rgstate[5]));
            return;
        }
        e = GetLastError();
        BOOL gr = p_GetScrollRange(h, sb, &mn, &mx);
        snprintf(v, vn, "smisc:b%d,k%d,%lu:%d,e%lu:rng%d,%d,%d:pos%d:st%lX", bar, sk, H(d % 400), ret, H(e), gr, mn, mx, p_GetScrollPos(h, sb),
                 H((DWORD)p_GetWindowLongW(W1.wnd, GWL_STYLE) & (WS_HSCROLL | WS_VSCROLL)));
    } else if (op == 20) {
        WCHAR nm[16];
        HINSTANCE hi = GetModuleHandleW(NULL);
        WNDCLASSEXW wc, gi;
        int ci = (int)(a % 6);
        for (int i = 0; i < 16; i++) { nm[i] = (WCHAR)kW1Cls[ci][i]; if (!nm[i]) break; }
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.style = (c & 1) ? CS_GLOBALCLASS : 0;
        wc.lpfnWndProc = w1_cls_proc;
        wc.hInstance = (c & 2) ? NULL : hi;
        wc.lpszClassName = nm;
        SetLastError(0);
        ATOM at = p_RegisterClassExW(&wc);
        e = at ? 0 : GetLastError();
        SetLastError(0);
        ATOM at2 = p_RegisterClassExW(&wc);
        DWORD e2 = at2 ? 0 : GetLastError();
        if (at2) p_UnregisterClassW(nm, wc.hInstance);
        memset(&gi, 0, sizeof(gi));
        gi.cbSize = sizeof(gi);
        BOOL g = p_GetClassInfoExW(hi, nm, &gi);
        W1.cls_nc = 0;
        HWND w = p_CreateWindowExW(0, nm, L"x", WS_CHILD, 0, 0, 20, 20, W1.wnd, (HMENU)(ULONG_PTR)77, hi, NULL);
        int nc = W1.cls_nc;
        if (w) p_DestroyWindow(w);
        SetLastError(0);
        BOOL u = p_UnregisterClassW(nm, wc.hInstance);
        DWORD e4 = u ? 0 : GetLastError();
        SetLastError(0);
        BOOL u2 = p_UnregisterClassW(nm, wc.hInstance);
        DWORD e5 = u2 ? 0 : GetLastError();
        memset(&gi, 0, sizeof(gi));
        gi.cbSize = sizeof(gi);
        BOOL g2 = p_GetClassInfoExW(NULL, nm, &gi);
        p_UnregisterClassW(nm, hi); /* never leave a shadowing class behind */
        snprintf(v, vn, "cls:%s,g%d,n%d:%d,e%lu:%d,e%lu:info%d,own%d:cw%d,nc%d:un%d,e%lu,%d,e%lu:sys%d,own%d", kW1Cls[ci], (int)(c & 1),
                 (c & 2) != 0, at != 0, H(e), at2 != 0, H(e2), g, g && gi.lpfnWndProc == w1_cls_proc, w != NULL, nc, u, H(e4), u2, H(e5),
                 g2, g2 && gi.lpfnWndProc == w1_cls_proc);
    } else if (op == 21) {
        static const DWORD kF[5] = { 0, PROCESS_DEP_ENABLE, PROCESS_DEP_ENABLE | PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION,
                                     PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION, 4 };
        int sk = (int)(c % 4);
        DWORD fl = 0xCDCD;
        BOOL perm = 7;
        if (!p_GetProcessDEPPolicy || !p_GetSystemDEPPolicy || !p_SetProcessDEPPolicy) { snprintf(v, vn, "dep:noapi"); return; }
        SetLastError(0);
        if (sk == 0) { int pol = (int)p_GetSystemDEPPolicy(); snprintf(v, vn, "depsys:%d", pol); return; }
        if (sk == 1) r = p_GetProcessDEPPolicy(GetCurrentProcess(), &fl, &perm);
        else if (sk == 2) r = p_GetProcessDEPPolicy(GetCurrentProcess(), NULL, NULL);
        else r = p_SetProcessDEPPolicy(kF[d % 5]);
        e = r ? 0 : GetLastError();
        DWORD fl2 = 0xCDCD;
        BOOL perm2 = 7;
        BOOL q = p_GetProcessDEPPolicy(GetCurrentProcess(), &fl2, &perm2);
        snprintf(v, vn, "dep:k%d,%lX:%d,e%lu:%lX,%d:q%d,%lX,%d", sk, H(sk == 3 ? kF[d % 5] : 0), r, H(e), H(sk == 1 && r ? fl : 0),
                 sk == 1 && r ? perm : -1, q, H(q ? fl2 : 0), q ? perm2 : -1);
    } else if (op == 22) {
        int sk = (int)(c % 6), before = W1.hook_n;
        UINT msg = W1_MSG + (UINT)(d % 4);
        LRESULT lr = -77;
        if (sk == 0) {
            if (W1.hook) {
                SetLastError(0);
                r = p_UnhookWindowsHookEx(W1.hook);
                e = r ? 0 : GetLastError();
                SetLastError(0);
                BOOL r2 = p_UnhookWindowsHookEx(W1.hook);
                DWORD e2 = r2 ? 0 : GetLastError();
                W1.hook = NULL;
                snprintf(v, vn, "unhook:%d,e%lu:%d,e%lu", r, H(e), r2, H(e2));
            } else {
                SetLastError(0);
                W1.hook = p_SetWindowsHookExW(WH_CALLWNDPROCRET, w1_hook_proc, NULL, GetCurrentThreadId());
                e = W1.hook ? 0 : GetLastError();
                snprintf(v, vn, "hook:%d,e%lu", W1.hook != NULL, H(e));
            }
            return;
        }
        if (sk == 1) lr = p_SendMessageW(W1.wnd, msg, a, d);
        else if (sk == 2) {
            DWORD_PTR res = 0xCDCD;
            lr = p_SendMessageTimeoutW(W1.wnd, msg, a, d, SMTO_NORMAL, 100, &res);
            lr = lr ? (LRESULT)res : -1;
        } else if (sk == 3) {
            MSG m;
            p_PostMessageW(W1.wnd, msg, a, d);
            lr = p_PeekMessageW(&m, W1.wnd, W1_MSG, W1_MSG + 3, PM_REMOVE) ? p_DispatchMessageW(&m) : -2;
        } else if (sk == 4) lr = p_SendNotifyMessageW(W1.wnd, msg, a, d);
        else lr = p_SendMessageW(W1.sbc, SBM_GETPOS, 0, 0);
        w1_hook_desc(before, s1, sizeof(s1));
        snprintf(v, vn, "hmsg:k%d,%lX,%lu,%lu:%ld:%s", sk, H(sk == 5 ? SBM_GETPOS : msg), H(a), H(d), (long)lr, s1);
    } else if (op == 23) {
        static const DWORD kLen[4] = { 256, 10, 1, 0 };
        static const DWORD kFl[6] = { 0, 0x1000 /* NAME_ONLY */, 0x2000 /* NO_ARGUMENTS */, 0x2 /* NO_MS_KEYWORDS */,
                                      0x4 | 0x10 /* NO_FUNCTION_RETURNS | NO_ALLOCATION_MODEL */, 0x800 /* 32_BIT_DECODE */ };
        char out[260];
        int mi = (int)(a % 10);
        DWORD n = kLen[c % 4], fl = kFl[(c >> 2) % 6];
        if (!p_UnDecorateSymbolName) { snprintf(v, vn, "undname:noapi"); return; }
        memset(out, 'Z', sizeof(out));
        out[sizeof(out) - 1] = 0;
        SetLastError(0);
        DWORD ret = p_UnDecorateSymbolName(kW1Undname[mi], out, n, fl);
        e = ret ? 0 : GetLastError();
        int untouched = out[0] == 'Z';
        out[n < 256 ? n : 255] = 0;
        snprintf(v, vn, "undname:%d,l%lu,f%lX:%lu,e%lu,u%d:%.150s", mi, H(n), H(fl), H(ret), H(e), untouched, out);
    } else {
        static const WCHAR *const kPath[3] = { L"C:\\sw91sym;srv*C:\\nosuch", L".", L"C:\\a;C:\\b;C:\\c" };
        static const DWORD kGl[3] = { 512, 5, 1 };
        int sk = (int)(c % 6);
        HANDLE ph = GetCurrentProcess();
        if (!p_SymInitializeW || !p_ImageRvaToVa || !p_MakeSureDirectoryPathExists) { snprintf(v, vn, "dbg:noapi"); return; }
        SetLastError(0);
        if (sk == 0) {
            r = p_SymInitializeW(ph, kPath[d % 3], FALSE);
            e = r ? 0 : GetLastError();
            if (r) W1.sym = 1;
            snprintf(v, vn, "syminit:p%lu,was%d:%d,e%lu", H(d % 3), W1.sym, r, H(e));
        } else if (sk == 1) {
            r = p_SymSetSearchPathW(ph, kPath[d % 3]);
            e = r ? 0 : GetLastError();
            snprintf(v, vn, "symset:p%lu,i%d:%d,e%lu", H(d % 3), W1.sym, r, H(e));
        } else if (sk == 2) {
            WCHAR pb[512];
            DWORD n = kGl[d % 3];
            for (int i = 0; i < 512; i++) pb[i] = 'Z';
            r = p_SymGetSearchPathW(ph, pb, n);
            e = r ? 0 : GetLastError();
            w2a(pb, r ? (n < 80 ? n : 80) : 0, s1, sizeof(s1));
            snprintf(v, vn, "symget:l%lu,i%d:%d,e%lu:%s", H(n), W1.sym, r, H(e), s1);
        } else if (sk == 3) {
            r = p_SymCleanup(ph);
            e = r ? 0 : GetLastError();
            W1.sym = 0;
            snprintf(v, vn, "symclean:%d,e%lu", r, H(e));
        } else if (sk == 4) {
            BYTE *base = (BYTE *)GetModuleHandleW(NULL);
            IMAGE_NT_HEADERS *nt = p_ImageNtHeader(base);
            IMAGE_SECTION_HEADER *sec = nt ? IMAGE_FIRST_SECTION(nt) : NULL, *last = NULL;
            int k = (int)(d % 5);
            ULONG rva = !nt ? 0 : k == 0 ? sec->VirtualAddress : k == 1 ? sec->VirtualAddress + 0x10 : k == 2 ? 0x10
                      : k == 3 ? nt->OptionalHeader.SizeOfImage + 0x1000 : sec[nt->FileHeader.NumberOfSections - 1].VirtualAddress + 4;
            BYTE *va = nt ? (BYTE *)p_ImageRvaToVa(nt, base, rva, (d & 8) ? NULL : &last) : NULL;
            e = va ? 0 : GetLastError();
            snprintf(v, vn, "rva2va:k%d,nt%d:%ld,e%lu,last%ld", k, nt != NULL, va ? (long)(va - base - (LONG_PTR)rva) : -1L, H(e),
                     last && sec ? (long)(last - sec) : -1L);
        } else {
            char p1[MAX_PATH + 64];
            int k = (int)(d % 3);
            if (!W1.tmp[0]) { snprintf(v, vn, "mkdirs:notmp"); return; }
            snprintf(p1, sizeof(p1), "%ssw91_%lu\\x\\y%s", W1.tmp, H(GetCurrentProcessId()), k == 0 ? "\\" : k == 1 ? "\\f.txt" : "");
            r = p_MakeSureDirectoryPathExists(p1);
            e = r ? 0 : GetLastError();
            char d0[MAX_PATH + 32], d1[MAX_PATH + 48], d2[MAX_PATH + 64];
            snprintf(d0, sizeof(d0), "%ssw91_%lu", W1.tmp, H(GetCurrentProcessId()));
            snprintf(d1, sizeof(d1), "%s\\x", d0);
            snprintf(d2, sizeof(d2), "%s\\y", d1);
            DWORD a0 = GetFileAttributesA(d0), a1 = GetFileAttributesA(d1), a2 = GetFileAttributesA(d2);
            RemoveDirectoryA(d2);
            RemoveDirectoryA(d1);
            RemoveDirectoryA(d0);
            snprintf(v, vn, "mkdirs:k%d:%d,e%lu:%d%d%d", k, r, H(e), a0 != INVALID_FILE_ATTRIBUTES, a1 != INVALID_FILE_ATTRIBUTES,
                     a2 != INVALID_FILE_ATTRIBUTES);
        }
    }
}

static void fuzz_win11_wineism_probes(void)
{
    const uint64_t seed = 0x9101E1E15A100001ULL;
    HMODULE mk = GetModuleHandleW(L"kernel32.dll"), mn = GetModuleHandleW(L"ntdll.dll");
    HMODULE mu = LoadLibraryA("user32.dll"), ma = LoadLibraryA("advapi32.dll"), md = LoadLibraryA("dbghelp.dll");
    HINSTANCE hi = GetModuleHandleW(NULL);
    int ok, wc = 0;
    char stage[48] = "noapi";
    LOAD(mk, GlobalAddAtomW); LOAD(mk, GlobalAddAtomExW); LOAD(mk, GlobalFindAtomW); LOAD(mk, GlobalGetAtomNameW); LOAD(mk, GlobalDeleteAtom);
    LOAD(mk, AddAtomW); LOAD(mk, FindAtomW); LOAD(mk, GetAtomNameW); LOAD(mk, DeleteAtom); LOAD(mn, NtQueryInformationAtom);
    LOAD(mn, RtlCreateAtomTable); LOAD(mn, RtlDestroyAtomTable); LOAD(mn, RtlAddAtomToAtomTable); LOAD(mn, RtlLookupAtomInAtomTable);
    LOAD(mn, RtlDeleteAtomFromAtomTable); LOAD(mn, RtlPinAtomInAtomTable); LOAD(mn, RtlQueryAtomInAtomTable); LOAD(mn, RtlEmptyAtomTable);
    LOAD(mu, SystemParametersInfoW); LOAD(mu, SystemParametersInfoForDpi); LOAD(ma, CryptAcquireContextW); LOAD(ma, CryptReleaseContext);
    LOAD(ma, CryptImportKey); LOAD(ma, CryptExportKey); LOAD(ma, CryptDestroyKey); LOAD(ma, CryptEncrypt); LOAD(ma, CryptDecrypt);
    LOAD(ma, CryptGetKeyParam); LOAD(ma, CryptSetKeyParam); LOAD(mk, CreateNamedPipeW); LOAD(mk, ConnectNamedPipe); LOAD(mk, DisconnectNamedPipe);
    LOAD(mk, PeekNamedPipe); LOAD(mk, SetNamedPipeHandleState); LOAD(mk, GetOverlappedResult); LOAD(mk, GetOverlappedResultEx);
    LOAD(mk, CancelIoEx); LOAD(mk, SetFileCompletionNotificationModes); LOAD(mk, CreateIoCompletionPort); LOAD(mk, GetQueuedCompletionStatus);
    LOAD(mk, GetSystemDEPPolicy); LOAD(mk, GetProcessDEPPolicy); LOAD(mk, SetProcessDEPPolicy); LOAD(mu, RegisterClassExW);
    LOAD(mu, UnregisterClassW); LOAD(mu, GetClassInfoExW); LOAD(mu, CreateWindowExW); LOAD(mu, DestroyWindow); LOAD(mu, DefWindowProcW);
    LOAD(mu, GetWindowLongW); LOAD(mu, SetScrollInfo); LOAD(mu, GetScrollInfo); LOAD(mu, SetScrollPos); LOAD(mu, GetScrollPos);
    LOAD(mu, SetScrollRange); LOAD(mu, GetScrollRange); LOAD(mu, EnableScrollBar); LOAD(mu, ShowScrollBar); LOAD(mu, GetScrollBarInfo);
    LOAD(mu, SetWindowsHookExW); LOAD(mu, UnhookWindowsHookEx); LOAD(mu, CallNextHookEx); LOAD(mu, SendMessageW); LOAD(mu, SendMessageTimeoutW);
    LOAD(mu, SendNotifyMessageW); LOAD(mu, PostMessageW); LOAD(mu, PeekMessageW); LOAD(mu, DispatchMessageW); LOAD(md, SymInitializeW);
    LOAD(md, SymCleanup); LOAD(md, SymSetSearchPathW); LOAD(md, SymGetSearchPathW); LOAD(md, UnDecorateSymbolName);
    LOAD(md, MakeSureDirectoryPathExists); LOAD(md, ImageNtHeader); LOAD(md, ImageRvaToVa);
    ok = p_GlobalAddAtomW && p_GlobalFindAtomW && p_GlobalGetAtomNameW && p_GlobalDeleteAtom && p_AddAtomW && p_FindAtomW && p_GetAtomNameW &&
         p_DeleteAtom && p_SystemParametersInfoW && p_CryptAcquireContextW && p_CryptReleaseContext && p_CryptImportKey && p_CryptExportKey &&
         p_CryptDestroyKey && p_CryptEncrypt && p_CryptDecrypt && p_CryptGetKeyParam && p_CryptSetKeyParam && p_CreateNamedPipeW &&
         p_ConnectNamedPipe && p_DisconnectNamedPipe && p_PeekNamedPipe && p_SetNamedPipeHandleState && p_GetOverlappedResult && p_CancelIoEx &&
         p_CreateIoCompletionPort && p_GetQueuedCompletionStatus && p_RegisterClassExW && p_UnregisterClassW && p_GetClassInfoExW &&
         p_CreateWindowExW && p_DestroyWindow && p_DefWindowProcW && p_GetWindowLongW && p_SetScrollInfo && p_GetScrollInfo && p_SetScrollPos &&
         p_GetScrollPos && p_SetScrollRange && p_GetScrollRange && p_EnableScrollBar && p_ShowScrollBar && p_GetScrollBarInfo &&
         p_SetWindowsHookExW && p_UnhookWindowsHookEx && p_CallNextHookEx && p_SendMessageW && p_SendMessageTimeoutW && p_SendNotifyMessageW &&
         p_PostMessageW && p_PeekMessageW && p_DispatchMessageW;
    memset(&W1, 0, sizeof(W1));
    for (int i = 0; i < 255; i++) w1_long255[i] = (WCHAR)(i < 5 ? "SW91L"[i] : 'a' + i % 26);
    for (int i = 0; i < 256; i++) w1_long256[i] = (WCHAR)(i < 5 ? "SW91M"[i] : 'a' + i % 26);
    w1_name[0] = L"SW91.Atom.Alpha";
    w1_name[1] = L"sw91.atom.ALPHA";
    w1_name[2] = L"#123";
    w1_name[3] = L"#0";
    w1_name[4] = w1_long255;
    w1_name[5] = w1_long256;
    w1_name[6] = L"#49152";
    w1_name[7] = L"";
    for (int i = 0; i < 5; i++) w1_ov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!GetTempPathA(MAX_PATH, W1.tmp)) W1.tmp[0] = 0;
    if (ok) {
        WNDCLASSEXW w;
        w1_purge();
        p_CryptAcquireContextW(&W1.aes, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        p_CryptAcquireContextW(&W1.full, NULL, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
        memset(&w, 0, sizeof(w));
        w.cbSize = sizeof(w);
        w.lpfnWndProc = w1_wnd_proc;
        w.hInstance = hi;
        w.lpszClassName = L"SW91W1";
        wc = p_RegisterClassExW(&w) != 0;
        W1.wnd = wc ? p_CreateWindowExW(0, L"SW91W1", L"sw91", WS_OVERLAPPED | WS_HSCROLL | WS_VSCROLL, 0, 0, 300, 200, NULL, NULL, hi, NULL) : NULL;
        W1.sbc = W1.wnd ? p_CreateWindowExW(0, L"ScrollBar", NULL, WS_CHILD | SBS_HORZ, 0, 0, 100, 16, W1.wnd, (HMENU)(ULONG_PTR)5, hi, NULL) : NULL;
        if (!W1.sbc) { ok = 0; snprintf(stage, sizeof(stage), "nowin:%d%d", wc, W1.wnd != NULL); }
    }
    run_domain("win11_wineism_probes", seed, 25, ok, stage, w1_step);
    if (ok) {
        w1_pipe_close();
        if (W1.hook) p_UnhookWindowsHookEx(W1.hook);
        if (W1.sym && p_SymCleanup) p_SymCleanup(GetCurrentProcess());
        for (int i = 0; i < 3; i++) if (W1.key[i]) p_CryptDestroyKey(W1.key[i]);
        if (W1.rsa) p_CryptDestroyKey(W1.rsa);
        if (W1.aes) p_CryptReleaseContext(W1.aes, 0);
        if (W1.full) p_CryptReleaseContext(W1.full, 0);
        if (W1.rtl) p_RtlDestroyAtomTable(W1.rtl);
        for (int i = 0; i < W1_NAMES; i++) for (int n = 0; n < 64 && W1.lat[i] && p_FindAtomW(w1_name[i]); n++) p_DeleteAtom(W1.lat[i]);
        w1_purge();
    }
    if (W1.wnd) p_DestroyWindow(W1.wnd);
    if (wc) p_UnregisterClassW(L"SW91W1", hi);
    for (int i = 0; i < 5; i++) if (w1_ov[i].hEvent) CloseHandle(w1_ov[i].hEvent);
}

/* =========================================================================
 * DOMAIN 2: NT security: tokens, impersonation, SIDs, ACLs, security descriptors, SDDL and AccessCheck (200 steps)
 * ========================================================================= */
/* The runner's own SIDs are machine-specific: account-domain SIDs (S-1-5-21-...) print as "dom", logon SIDs (S-1-5-5-...)
 * as "logon", everything else (well-known, built-in, integrity labels) as its string. Group and privilege lists are logged
 * as counts plus a hash over the well-known part. SIDs and ACLs live in static buffers because the absolute security
 * descriptor points into them; only duplicates of the process token are adjusted, and the thread reverts at the end. */
static BOOL (WINAPI *p_OpenProcessToken)(HANDLE, DWORD, HANDLE *);
static BOOL (WINAPI *p_OpenThreadToken)(HANDLE, DWORD, BOOL, HANDLE *);
static BOOL (WINAPI *p_DuplicateTokenEx)(HANDLE, DWORD, SECURITY_ATTRIBUTES *, SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE, HANDLE *);
static BOOL (WINAPI *p_SetThreadToken)(HANDLE *, HANDLE);
static BOOL (WINAPI *p_ImpersonateSelf)(SECURITY_IMPERSONATION_LEVEL);
static BOOL (WINAPI *p_RevertToSelf)(void);
static BOOL (WINAPI *p_GetTokenInformation)(HANDLE, TOKEN_INFORMATION_CLASS, void *, DWORD, DWORD *);
static BOOL (WINAPI *p_CheckTokenMembership)(HANDLE, PSID, BOOL *);
static BOOL (WINAPI *p_AdjustTokenPrivileges)(HANDLE, BOOL, TOKEN_PRIVILEGES *, DWORD, TOKEN_PRIVILEGES *, DWORD *);
static BOOL (WINAPI *p_LookupPrivilegeValueW)(LPCWSTR, LPCWSTR, LUID *);
static BOOL (WINAPI *p_LookupPrivilegeNameW)(LPCWSTR, LUID *, LPWSTR, DWORD *);
static BOOL (WINAPI *p_CreateWellKnownSid)(WELL_KNOWN_SID_TYPE, PSID, PSID, DWORD *);
static BOOL (WINAPI *p_IsWellKnownSid)(PSID, WELL_KNOWN_SID_TYPE);
static BOOL (WINAPI *p_ConvertSidToStringSidW)(PSID, LPWSTR *);
static BOOL (WINAPI *p_ConvertStringSidToSidW)(LPCWSTR, PSID *);
static BOOL (WINAPI *p_IsValidSid)(PSID);
static DWORD (WINAPI *p_GetLengthSid)(PSID);
static BOOL (WINAPI *p_CopySid)(DWORD, PSID, PSID);
static BOOL (WINAPI *p_EqualSid)(PSID, PSID);
static BOOL (WINAPI *p_EqualPrefixSid)(PSID, PSID);
static PUCHAR (WINAPI *p_GetSidSubAuthorityCount)(PSID);
static DWORD (WINAPI *p_GetSidLengthRequired)(UCHAR);
static BOOL (WINAPI *p_InitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
static BOOL (WINAPI *p_SetSecurityDescriptorOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorSacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
static BOOL (WINAPI *p_GetSecurityDescriptorControl)(PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL *, DWORD *);
static DWORD (WINAPI *p_GetSecurityDescriptorLength)(PSECURITY_DESCRIPTOR);
static BOOL (WINAPI *p_IsValidSecurityDescriptor)(PSECURITY_DESCRIPTOR);
static BOOL (WINAPI *p_MakeSelfRelativeSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *);
static BOOL (WINAPI *p_MakeAbsoluteSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *, PACL, DWORD *, PACL, DWORD *, PSID, DWORD *,
                                        PSID, DWORD *);
static BOOL (WINAPI *p_InitializeAcl)(PACL, DWORD, DWORD);
static BOOL (WINAPI *p_GetAclInformation)(PACL, void *, DWORD, ACL_INFORMATION_CLASS);
static BOOL (WINAPI *p_AddAccessAllowedAceEx)(PACL, DWORD, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAccessDeniedAceEx)(PACL, DWORD, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAccessAllowedAce)(PACL, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAuditAccessAceEx)(PACL, DWORD, DWORD, DWORD, PSID, BOOL, BOOL);
static BOOL (WINAPI *p_AddMandatoryAce)(PACL, DWORD, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_GetAce)(PACL, DWORD, void **);
static BOOL (WINAPI *p_DeleteAce)(PACL, DWORD);
static BOOL (WINAPI *p_FindFirstFreeAce)(PACL, void **);
static BOOL (WINAPI *p_ConvertStringSecurityDescriptorToSecurityDescriptorW)(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, ULONG *);
static BOOL (WINAPI *p_ConvertSecurityDescriptorToStringSecurityDescriptorW)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPWSTR *,
                                                                               ULONG *);
static BOOL (WINAPI *p_AccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, GENERIC_MAPPING *, PRIVILEGE_SET *, DWORD *, DWORD *, BOOL *);
static void (WINAPI *p_MapGenericMask)(DWORD *, GENERIC_MAPPING *);
static HLOCAL (WINAPI *p_LocalFree)(HLOCAL);

static struct {
    HANDLE ptok, imp, dup[2];
    int impersonating;
    SECURITY_DESCRIPTOR sd;
    BYTE sid[4][SECURITY_MAX_SID_SIZE];
    int sidok[4];
    BYTE acl[2][512];
    BYTE rel[1024];
    DWORD reln;
} T2;

static GENERIC_MAPPING kT2Map = { 0x0001 | 0x0010, 0x0002 | 0x0020, 0x0004 | 0x0040, 0x1F01FF };

static void t2_sid(PSID s, char *o, size_t on)
{
    WCHAR *str = NULL;
    if (!s) { snprintf(o, on, "null"); return; }
    if (!p_ConvertSidToStringSidW(s, &str) || !str) { snprintf(o, on, "bad%lu", H(GetLastError())); return; }
    if (!wcsncmp(str, L"S-1-5-21-", 9)) snprintf(o, on, "dom");
    else if (!wcsncmp(str, L"S-1-5-5-", 8)) snprintf(o, on, "logon");
    else w2a(str, 60, o, on);
    p_LocalFree(str);
}

static HANDLE t2_tok(uint32_t k)
{
    k %= 4;
    return k == 0 ? T2.ptok : k == 1 ? T2.imp : T2.dup[k - 2];
}

/* Fixed well-known SIDs for membership and ACEs: Everyone, Administrators, Users, Authenticated Users, SYSTEM, Interactive,
 * High IL, Anonymous. */
static const WCHAR *const kT2Wk[8] = { L"S-1-1-0", L"S-1-5-32-544", L"S-1-5-32-545", L"S-1-5-11", L"S-1-5-18", L"S-1-5-4",
                                       L"S-1-16-12288", L"S-1-5-7" };

static int t2_sid_from(const WCHAR *s, BYTE *out)
{
    PSID p = NULL;
    int ok = p_ConvertStringSidToSidW(s, &p) && p && p_CopySid(SECURITY_MAX_SID_SIZE, out, p);
    if (p) p_LocalFree(p);
    return ok;
}

static void t2_acl_desc(PACL acl, char *o, size_t on)
{
    ACL_SIZE_INFORMATION si;
    ACL_REVISION_INFORMATION ri;
    memset(&si, 0, sizeof(si));
    ri.AclRevision = 0;
    BOOL a = p_GetAclInformation(acl, &si, sizeof(si), AclSizeInformation);
    BOOL b = p_GetAclInformation(acl, &ri, sizeof(ri), AclRevisionInformation);
    snprintf(o, on, "%d,n%lu,u%lu,f%lu,r%d:%lu#%08X", a, H(si.AceCount), H(si.AclBytesInUse), H(si.AclBytesFree), b, H(ri.AclRevision),
             (unsigned)(a ? afnv(acl, si.AclBytesInUse < 512 ? si.AclBytesInUse : 512) : 0));
}

static void t2_sd_desc(PSECURITY_DESCRIPTOR sd, char *o, size_t on)
{
    SECURITY_DESCRIPTOR_CONTROL ctl = 0;
    DWORD rev = 0;
    BOOL c = p_GetSecurityDescriptorControl(sd, &ctl, &rev);
    snprintf(o, on, "ctl%d:%04X,r%lu,len%lu,v%d", c, (unsigned)ctl, H(rev), H(p_GetSecurityDescriptorLength(sd)), p_IsValidSecurityDescriptor(sd));
}

static void t2_sddl_of(PSECURITY_DESCRIPTOR sd, SECURITY_INFORMATION si, char *o, size_t on)
{
    WCHAR *str = NULL;
    ULONG n = 0;
    SetLastError(0);
    BOOL r = p_ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, si, &str, &n);
    DWORD e = r ? 0 : GetLastError();
    char t[180];
    t[0] = 0;
    if (r && str) {
        /* account-domain SIDs inside SDDL are runner-specific: cut them */
        WCHAR *p = wcsstr(str, L"S-1-5-21-");
        if (p) *p = 0;
        w2a(str, 170, t, sizeof(t));
        p_LocalFree(str);
    }
    snprintf(o, on, "%d,e%lu,n%lu:%s", r, H(e), H(r ? n : 0), t);
}

/* Describes one GetTokenInformation result. */
static void t2_info(int cls, const BYTE *b, DWORD n, char *o, size_t on)
{
    char s1[80];
    DWORD v = 0;
    if (n >= 4) memcpy(&v, b, 4);
    switch (cls) {
    case TokenUser: case TokenOwner: case TokenPrimaryGroup: case TokenIntegrityLevel: {
        PSID s;
        memcpy(&s, b, sizeof(s));
        t2_sid(s, s1, sizeof(s1));
        if (cls == TokenIntegrityLevel || cls == TokenUser) snprintf(o, on, "%s,a%lX", s1, H(*(const DWORD *)(b + sizeof(void *))));
        else snprintf(o, on, "%s", s1);
        break;
    }
    case TokenGroups: {
        const TOKEN_GROUPS *g = (const TOKEN_GROUPS *)b;
        uint32_t h = 2166136261u;
        int ndom = 0, nlogon = 0;
        DWORD adm = 0, il = 0;
        for (DWORD i = 0; i < g->GroupCount; i++) {
            t2_sid(g->Groups[i].Sid, s1, sizeof(s1));
            if (!strcmp(s1, "dom")) ndom++;
            else if (!strcmp(s1, "logon")) nlogon++;
            else {
                h = fnv_acc(h, s1, strlen(s1));
                h = fnv_acc(h, &g->Groups[i].Attributes, 4);
            }
            if (!strcmp(s1, "S-1-5-32-544")) adm = g->Groups[i].Attributes;
            if (!strncmp(s1, "S-1-16-", 7)) il = g->Groups[i].Attributes;
        }
        snprintf(o, on, "n%lu,dom%d,logon%d,adm%lX,il%lX#%08X", H(g->GroupCount), ndom, nlogon, H(adm), H(il), (unsigned)h);
        break;
    }
    case TokenPrivileges: {
        const TOKEN_PRIVILEGES *p = (const TOKEN_PRIVILEGES *)b;
        uint32_t h = 2166136261u;
        for (DWORD i = 0; i < p->PrivilegeCount; i++) {
            DWORD x[2] = { p->Privileges[i].Luid.LowPart, p->Privileges[i].Attributes };
            h = fnv_acc(h, x, sizeof(x));
        }
        snprintf(o, on, "n%lu#%08X", H(p->PrivilegeCount), (unsigned)h);
        break;
    }
    case TokenStatistics: {
        const TOKEN_STATISTICS *s = (const TOKEN_STATISTICS *)b;
        snprintf(o, on, "t%d,l%d,g%lu,p%lu", (int)s->TokenType, (int)s->ImpersonationLevel, H(s->GroupCount), H(s->PrivilegeCount));
        break;
    }
    case TokenSource:
        snprintf(o, on, "%.8s", ((const TOKEN_SOURCE *)b)->SourceName);
        break;
    default:
        snprintf(o, on, "v%lX", H(v));
    }
}

static void t2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[200];
    BOOL r = 7;
    DWORD e = 0;
    int sl = (int)(b & 1);
    if (op == 0) {
        static const DWORD kAcc[5] = { TOKEN_QUERY, TOKEN_QUERY | TOKEN_DUPLICATE, TOKEN_ALL_ACCESS, 0, TOKEN_ADJUST_DEFAULT };
        HANDLE h = NULL;
        DWORD acc = kAcc[c % 5], tt = 0, rl = 0;
        SetLastError(0);
        r = p_OpenProcessToken(GetCurrentProcess(), acc, &h);
        e = r ? 0 : GetLastError();
        BOOL q = r && p_GetTokenInformation(h, TokenType, &tt, 4, &rl);
        DWORD e2 = q ? 0 : GetLastError();
        if (r && (d & 1)) { if (T2.ptok) CloseHandle(T2.ptok); T2.ptok = h; h = NULL; }
        if (h) CloseHandle(h);
        snprintf(v, vn, "optok:%lX,imp%d:%d,e%lu:q%d,e%lu,t%lu", H(acc), T2.impersonating, r, H(e), q, H(e2), H(tt));
    } else if (op == 1) {
        HANDLE h = NULL;
        DWORD tt = 0, lv = 99, rl = 0;
        SetLastError(0);
        r = p_OpenThreadToken(GetCurrentThread(), (c & 2) ? TOKEN_QUERY | TOKEN_IMPERSONATE : TOKEN_QUERY, (BOOL)(c & 1), &h);
        e = r ? 0 : GetLastError();
        if (r) {
            p_GetTokenInformation(h, TokenType, &tt, 4, &rl);
            p_GetTokenInformation(h, TokenImpersonationLevel, &lv, 4, &rl);
            CloseHandle(h);
        }
        snprintf(v, vn, "othtok:self%d,imp%d:%d,e%lu,t%lu,l%lu", (int)(c & 1), T2.impersonating, r, H(e), H(tt), H(lv));
    } else if (op == 2) {
        static const DWORD kAcc[3] = { TOKEN_ALL_ACCESS, MAXIMUM_ALLOWED, TOKEN_QUERY };
        HANDLE src = (d & 3) == 3 ? T2.imp : T2.ptok, h = NULL;
        SECURITY_IMPERSONATION_LEVEL lv = (SECURITY_IMPERSONATION_LEVEL)(c % 5); /* 4 is out of range */
        TOKEN_TYPE tt = (c & 8) ? TokenPrimary : TokenImpersonation;
        DWORD qt = 0, ql = 99, rl = 0;
        SetLastError(0);
        r = p_DuplicateTokenEx(src, kAcc[(c >> 4) % 3], NULL, lv, tt, &h);
        e = r ? 0 : GetLastError();
        if (r) {
            p_GetTokenInformation(h, TokenType, &qt, 4, &rl);
            if (!p_GetTokenInformation(h, TokenImpersonationLevel, &ql, 4, &rl)) ql = 100 + GetLastError();
            if (T2.dup[sl]) CloseHandle(T2.dup[sl]);
            T2.dup[sl] = h;
        }
        snprintf(v, vn, "dup:s%d,src%d,l%d,t%d,a%lX:%d,e%lu:t%lu,l%lu", sl, (d & 3) == 3, (int)lv, (int)tt, H(kAcc[(c >> 4) % 3]), r, H(e),
                 H(qt), H(ql));
    } else if (op == 3) {
        int sk = (int)(c % 4);
        SetLastError(0);
        if (sk == 0) { r = p_SetThreadToken(NULL, T2.dup[sl]); if (r) T2.impersonating = T2.dup[sl] != NULL; }
        else if (sk == 1) { r = p_ImpersonateSelf((SECURITY_IMPERSONATION_LEVEL)((d % 5))); if (r) T2.impersonating = 1; }
        else if (sk == 2) { r = p_RevertToSelf(); if (r) T2.impersonating = 0; }
        else { r = p_SetThreadToken(NULL, NULL); if (r) T2.impersonating = 0; }
        e = r ? 0 : GetLastError();
        HANDLE h = NULL;
        DWORD lv = 99, rl = 0;
        BOOL q = p_OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &h);
        DWORD e2 = q ? 0 : GetLastError();
        if (q) { p_GetTokenInformation(h, TokenImpersonationLevel, &lv, 4, &rl); CloseHandle(h); }
        snprintf(v, vn, "imp:k%d,s%d,l%lu:%d,e%lu:thr%d,e%lu,l%lu", sk, sl, H(sk == 1 ? d % 5 : 0), r, H(e), q, H(e2), H(lv));
    } else if (op == 4) {
        static const int kCls[18] = { TokenUser, TokenGroups, TokenPrivileges, TokenOwner, TokenPrimaryGroup, TokenSource, TokenType,
                                      TokenImpersonationLevel, TokenStatistics, TokenSessionId, TokenElevationType, TokenElevation,
                                      TokenHasRestrictions, TokenIntegrityLevel, TokenUIAccess, TokenMandatoryPolicy, TokenIsAppContainer,
                                      TokenVirtualizationAllowed };
        union { BYTE b[4096]; void *align; } u;
        int cls = kCls[c % 18], tk = (int)(a % 4), sz = (int)(d % 4);
        HANDLE h = t2_tok((uint32_t)tk);
        DWORD rl = 0xCDCD, n = sz == 0 ? 0 : sz == 1 ? 2 : sizeof(u.b);
        memset(&u, 0, sizeof(u));
        if (sz == 3) { /* exact size from a size query */
            DWORD need = 0;
            p_GetTokenInformation(h, (TOKEN_INFORMATION_CLASS)cls, NULL, 0, &need);
            n = need && need <= sizeof(u.b) ? need : sizeof(u.b);
        }
        SetLastError(0);
        r = p_GetTokenInformation(h, (TOKEN_INFORMATION_CLASS)cls, sz == 0 ? NULL : u.b, n, &rl);
        e = r ? 0 : GetLastError();
        s1[0] = 0;
        if (r) t2_info(cls, u.b, rl, s1, sizeof(s1));
        snprintf(v, vn, "tinfo:t%d,h%d,c%d,b%d:%d,e%lu,rl%lu:%s", tk, h != NULL, cls, sz, r, H(e), H(rl), s1);
    } else if (op == 5) {
        BYTE sid[SECURITY_MAX_SID_SIZE];
        int wi = (int)(c % 8), tk = (int)(a % 5);
        HANDLE h = tk == 4 ? NULL : t2_tok((uint32_t)tk);
        BOOL is = 7;
        if (!t2_sid_from(kT2Wk[wi], sid)) { snprintf(v, vn, "member:nosid"); return; }
        SetLastError(0);
        r = p_CheckTokenMembership(h, sid, &is);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "member:t%d,h%d,w%d,imp%d:%d,e%lu,is%d", tk, h != NULL || tk == 4, wi, T2.impersonating, r, H(e), r ? is : -1);
    } else if (op == 6) {
        static const WCHAR *const kPriv[5] = { L"SeShutdownPrivilege", L"SeChangeNotifyPrivilege", L"SeDebugPrivilege",
                                               L"SeTimeZonePrivilege", L"SeNoSuchPrivilege" };
        static const DWORD kAttr[4] = { SE_PRIVILEGE_ENABLED, 0, SE_PRIVILEGE_REMOVED, SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        union { TOKEN_PRIVILEGES tp; BYTE b[64]; } u, prev;
        int pi = (int)(c % 5);
        LUID l = { 0, 0 };
        WCHAR nm[64];
        DWORD nn = 64, pl = (d & 3) == 3 ? 4 : sizeof(prev), rl = 0xCDCD;
        BOOL lk = p_LookupPrivilegeValueW(NULL, kPriv[pi], &l);
        DWORD el = lk ? 0 : GetLastError();
        BOOL ln = lk && p_LookupPrivilegeNameW(NULL, &l, nm, &nn);
        if (!ln) nm[0] = 0;
        w2a(nm, 40, s1, sizeof(s1));
        if (!T2.dup[sl]) { snprintf(v, vn, "adjpriv:nodup:lk%d,e%lu,%lu:%s", lk, H(el), H(l.LowPart), s1); return; }
        memset(&u, 0, sizeof(u));
        memset(&prev, 0xCD, sizeof(prev));
        u.tp.PrivilegeCount = (d & 4) ? 0 : 1;
        u.tp.Privileges[0].Luid = l;
        u.tp.Privileges[0].Attributes = kAttr[(c >> 3) % 4];
        SetLastError(0);
        r = p_AdjustTokenPrivileges(T2.dup[sl], (d & 8) != 0, &u.tp, (d & 16) ? 0 : pl, (d & 16) ? NULL : &prev.tp, (d & 16) ? NULL : &rl);
        e = GetLastError(); /* ERROR_NOT_ALL_ASSIGNED comes with TRUE */
        snprintf(v, vn, "adjpriv:s%d,%lu,a%lX,all%d,n%lu,pl%lu,np%d:%d,e%lu,rl%lu,pc%lu:%s", sl, H(l.LowPart), H(u.tp.Privileges[0].Attributes),
                 (d & 8) != 0, H(u.tp.PrivilegeCount), H(pl), (d & 16) != 0, r, H(e), H((d & 16) ? 0 : rl),
                 H(r && !(d & 16) && pl >= 4 ? prev.tp.PrivilegeCount : 0), s1);
    } else if (op == 7) {
        static const DWORD kSz[3] = { 0, 8, SECURITY_MAX_SID_SIZE };
        BYTE sid[SECURITY_MAX_SID_SIZE + 8];
        int ty = (int)(a % 125);
        DWORD n = kSz[c % 3];
        SetLastError(0);
        r = p_CreateWellKnownSid((WELL_KNOWN_SID_TYPE)ty, NULL, (c % 3) == 0 ? NULL : sid, &n);
        e = r ? 0 : GetLastError();
        s1[0] = 0;
        int wk = -1;
        if (r) { t2_sid(sid, s1, sizeof(s1)); wk = p_IsWellKnownSid(sid, (WELL_KNOWN_SID_TYPE)ty); }
        if (r && (d & 1) && p_CopySid(SECURITY_MAX_SID_SIZE, T2.sid[sl + 2], sid)) T2.sidok[sl + 2] = 1;
        snprintf(v, vn, "wksid:%d,b%lu:%d,e%lu,n%lu,wk%d:%s", ty, H(kSz[c % 3]), r, H(e), H(n), wk, s1);
    } else if (op == 8) {
        static const WCHAR *const kStr[24] = {
            L"S-1-5-32-544", L"BA", L"WD", L"SY", L"S-1-1-0", L"s-1-5-18", L"S-1-5-21-1-2-3-500", L"S-1-0x5-18", L"S-1-5-", L"S-1-16-12288",
            L"S-1-5-32-544-", L"S-1-281474976710655-1", L"S-1-281474976710656-1", L"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
            L"AN", L"HI", L"OW", L"LW", L"", L"S-2-5-18", L" S-1-5-18", L"DA", L"S-1-5-32-4294967295", L"S-1-5-32-4294967296",
        };
        PSID p = NULL;
        int si = (int)(a % 24);
        SetLastError(0);
        r = p_ConvertStringSidToSidW(kStr[si], &p);
        e = r ? 0 : GetLastError();
        s1[0] = 0;
        DWORD len = 0;
        int sub = -1;
        if (r && p) {
            t2_sid(p, s1, sizeof(s1));
            len = p_GetLengthSid(p);
            sub = *p_GetSidSubAuthorityCount(p);
            if ((d & 1) && p_IsValidSid(p) && p_CopySid(SECURITY_MAX_SID_SIZE, T2.sid[sl], p)) T2.sidok[sl] = 1;
            p_LocalFree(p);
        }
        snprintf(v, vn, "strsid:%d:%d,e%lu,len%lu,sub%d:%s", si, r, H(e), H(len), sub, s1);
    } else if (op == 9) {
        static const DWORD kRev[3] = { SECURITY_DESCRIPTOR_REVISION, 2, 0 };
        DWORD rv = kRev[c % 3];
        SetLastError(0);
        r = p_InitializeSecurityDescriptor(&T2.sd, rv);
        e = r ? 0 : GetLastError();
        t2_sd_desc(&T2.sd, s1, sizeof(s1));
        snprintf(v, vn, "sdinit:r%lu:%d,e%lu:%s", H(rv), r, H(e), s1);
    } else if (op == 10) {
        int sk = (int)(c % 4), si = (int)(a % 4), ai = (int)(d % 3);
        PSID sid = T2.sidok[si] && !(d & 8) ? (PSID)T2.sid[si] : NULL;
        PACL acl = ai == 2 ? NULL : (PACL)T2.acl[ai];
        BOOL def = (c >> 2) & 1, pres = !((c >> 3) & 1);
        SetLastError(0);
        if (sk == 0) r = p_SetSecurityDescriptorOwner(&T2.sd, sid, def);
        else if (sk == 1) r = p_SetSecurityDescriptorGroup(&T2.sd, sid, def);
        else if (sk == 2) r = p_SetSecurityDescriptorDacl(&T2.sd, pres, acl, def);
        else r = p_SetSecurityDescriptorSacl(&T2.sd, pres, acl, def);
        e = r ? 0 : GetLastError();
        t2_sd_desc(&T2.sd, s1, sizeof(s1));
        snprintf(v, vn, "sdset:k%d,s%d,a%d,d%d,p%d,sid%d:%d,e%lu:%s", sk, si, ai, def, pres, sid != NULL, r, H(e), s1);
    } else if (op == 11) {
        static const DWORD kSz[4] = { 512, 8, 7, 100 };
        static const DWORD kRev[4] = { ACL_REVISION, ACL_REVISION_DS, 1, 5 };
        int ai = (int)(a & 1);
        DWORD sz = kSz[c % 4], rv = kRev[(c >> 2) % 4];
        SetLastError(0);
        r = p_InitializeAcl((PACL)T2.acl[ai], sz, rv);
        e = r ? 0 : GetLastError();
        t2_acl_desc((PACL)T2.acl[ai], s1, sizeof(s1));
        snprintf(v, vn, "aclinit:a%d,sz%lu,r%lu:%d,e%lu:%s", ai, H(sz), H(rv), r, H(e), s1);
    } else if (op == 12) {
        static const DWORD kFl[6] = { 0, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE, INHERITED_ACE, 0xFF, NO_PROPAGATE_INHERIT_ACE };
        static const DWORD kMask[5] = { GENERIC_READ, FILE_ALL_ACCESS, 0x1200A9, 0, GENERIC_ALL | 0x1 };
        int ai = (int)(a & 1), sk = (int)(c % 5), wi = (int)(d % 8);
        DWORD fl = kFl[(c >> 3) % 6], mask = kMask[(d >> 3) % 5], rv = (d & 0x80) ? ACL_REVISION_DS : ACL_REVISION;
        BYTE sid[SECURITY_MAX_SID_SIZE];
        if (!t2_sid_from(kT2Wk[wi], sid)) { snprintf(v, vn, "aceadd:nosid"); return; }
        SetLastError(0);
        if (sk == 0) r = p_AddAccessAllowedAceEx((PACL)T2.acl[ai], rv, fl, mask, sid);
        else if (sk == 1) r = p_AddAccessDeniedAceEx((PACL)T2.acl[ai], rv, fl, mask, sid);
        else if (sk == 2) r = p_AddAccessAllowedAce((PACL)T2.acl[ai], rv, mask, sid);
        else if (sk == 3) r = p_AddAuditAccessAceEx((PACL)T2.acl[ai], rv, fl, mask, sid, (d >> 8) & 1, (d >> 9) & 1);
        else r = p_AddMandatoryAce ? p_AddMandatoryAce((PACL)T2.acl[ai], rv, fl, (d >> 8) & 7, sid) : 9;
        e = r == TRUE ? 0 : GetLastError();
        t2_acl_desc((PACL)T2.acl[ai], s1, sizeof(s1));
        snprintf(v, vn, "aceadd:a%d,k%d,r%lu,f%lX,m%lX,w%d:%d,e%lu:%s", ai, sk, H(rv), H(fl), H(mask), wi, r, H(e), s1);
    } else if (op == 13) {
        static const DWORD kIdx[5] = { 0, 1, 2, 5, 0xFFFF };
        int ai = (int)(a & 1), sk = (int)(c % 3);
        DWORD idx = kIdx[(c >> 2) % 5];
        void *ace = NULL;
        SetLastError(0);
        if (sk == 0) {
            r = p_GetAce((PACL)T2.acl[ai], idx, &ace);
            e = r ? 0 : GetLastError();
            s1[0] = 0;
            if (r && ace) {
                const ACE_HEADER *hd = (const ACE_HEADER *)ace;
                const ACCESS_ALLOWED_ACE *aa = (const ACCESS_ALLOWED_ACE *)ace;
                char ss[80];
                t2_sid((PSID)&aa->SidStart, ss, sizeof(ss));
                snprintf(s1, sizeof(s1), "t%u,f%X,sz%u,m%lX,%s,off%ld", hd->AceType, hd->AceFlags, hd->AceSize, H(aa->Mask), ss,
                         (long)((BYTE *)ace - T2.acl[ai]));
            }
            snprintf(v, vn, "getace:a%d,i%lu:%d,e%lu:%s", ai, H(idx), r, H(e), s1);
        } else if (sk == 1) {
            r = p_DeleteAce((PACL)T2.acl[ai], idx);
            e = r ? 0 : GetLastError();
            t2_acl_desc((PACL)T2.acl[ai], s1, sizeof(s1));
            snprintf(v, vn, "delace:a%d,i%lu:%d,e%lu:%s", ai, H(idx), r, H(e), s1);
        } else {
            r = p_FindFirstFreeAce((PACL)T2.acl[ai], &ace);
            e = r ? 0 : GetLastError();
            snprintf(v, vn, "freeace:a%d:%d,e%lu,off%ld", ai, r, H(e), r && ace ? (long)((BYTE *)ace - T2.acl[ai]) : -1L);
        }
    } else if (op == 14) {
        int sk = (int)(c % 3);
        DWORD n = sk == 0 ? 0 : sk == 1 ? 12 : sizeof(T2.rel);
        BYTE tmp[1024];
        PSECURITY_DESCRIPTOR src = (d & 7) == 7 && T2.reln ? (PSECURITY_DESCRIPTOR)T2.rel : (PSECURITY_DESCRIPTOR)&T2.sd;
        memset(tmp, 0, sizeof(tmp));
        SetLastError(0);
        r = p_MakeSelfRelativeSD(src, sk == 0 ? NULL : tmp, &n);
        e = r ? 0 : GetLastError();
        if (r && src == &T2.sd && n <= sizeof(T2.rel)) { memcpy(T2.rel, tmp, n); T2.reln = n; }
        s1[0] = 0;
        if (r) t2_sd_desc(tmp, s1, sizeof(s1));
        DWORD sdl = r ? p_GetSecurityDescriptorLength(tmp) : 0; /* *lpdwBufferLength may stay at the buffer size */
        snprintf(v, vn, "mkrel:k%d,rel%d:%d,e%lu,n%lu:%s#%08X", sk, src != &T2.sd, r, H(e), H(n), s1, (unsigned)(r ? afnv(tmp, sdl < 1024 ? sdl : 1024) : 0));
    } else if (op == 15) {
        SECURITY_DESCRIPTOR abs;
        union { ACL a; BYTE b[512]; } dacl, sacl;
        BYTE own[SECURITY_MAX_SID_SIZE], grp[SECURITY_MAX_SID_SIZE];
        int sk = (int)(c % 3);
        DWORD as = sk ? sizeof(abs) : 0, ds = sk ? (sk == 1 ? 4 : 512) : 0, ss = ds, os = sk ? SECURITY_MAX_SID_SIZE : 0, gs = os;
        PSECURITY_DESCRIPTOR src = (d & 7) == 7 ? (PSECURITY_DESCRIPTOR)&T2.sd : (PSECURITY_DESCRIPTOR)T2.rel;
        if (!T2.reln && src != &T2.sd) { snprintf(v, vn, "mkabs:norel"); return; }
        SetLastError(0);
        r = p_MakeAbsoluteSD(src, sk ? &abs : NULL, &as, sk ? &dacl.a : NULL, &ds, sk ? &sacl.a : NULL, &ss, sk ? own : NULL, &os,
                             sk ? grp : NULL, &gs);
        e = r ? 0 : GetLastError();
        s1[0] = s2[0] = 0;
        if (r) { t2_sd_desc(&abs, s1, sizeof(s1)); t2_sddl_of(&abs, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                                                DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION, s2, sizeof(s2)); }
        snprintf(v, vn, "mkabs:k%d,abs%d:%d,e%lu:%lu,%lu,%lu,%lu,%lu:%s:%.120s", sk, src == &T2.sd, r, H(e), H(as), H(ds), H(ss), H(os), H(gs),
                 s1, s2);
    } else if (op == 16) {
        static const WCHAR *const kSddl[16] = {
            L"O:BAG:SYD:(A;;GA;;;WD)", L"D:P(A;OICI;FA;;;SY)(D;;FW;;;WD)", L"O:SYD:(A;;0x1200a9;;;BU)S:(ML;;NW;;;LW)",
            L"D:(A;;GA;;;S-1-5-32-544)(A;ID;GR;;;AU)", L"D:AI(A;;CC;;;WD)", L"garbage", L"", L"D:(A;;GA;;;XX)", L"O:BA",
            L"D:(XA;;FX;;;WD;(Title==\"x\"))", L"D:(A;;GA;;;S-1-5-21-1-2-3-500)", L"D:NO_ACCESS_CONTROL",
            L"D:(A;;0x1;;;WD)(A;;0x2;;;WD)(D;;0x4;;;AN)", L"S:(AU;SAFA;FA;;;WD)", L"O:OWG:DU", L"D:(A;;GA;;;CO)(A;;GR;;;IU)",
        };
        static const SECURITY_INFORMATION kSi[4] = { OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                                     DACL_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, 0 };
        PSECURITY_DESCRIPTOR psd = NULL;
        ULONG n = 0xCDCD;
        int si = (int)(a % 16);
        DWORD rv = (c & 7) == 7 ? 2 : SDDL_REVISION_1;
        SetLastError(0);
        r = p_ConvertStringSecurityDescriptorToSecurityDescriptorW(kSddl[si], rv, &psd, (c & 8) ? NULL : &n);
        e = r ? 0 : GetLastError();
        s1[0] = s2[0] = 0;
        if (r && psd) {
            t2_sd_desc(psd, s1, sizeof(s1));
            t2_sddl_of(psd, kSi[(c >> 4) % 4], s2, sizeof(s2));
            if ((d & 3) == 3 && p_IsValidSecurityDescriptor(psd)) { DWORD ln = p_GetSecurityDescriptorLength(psd); if (ln <= sizeof(T2.rel)) { memcpy(T2.rel, psd, ln); T2.reln = ln; } }
            p_LocalFree(psd);
        }
        snprintf(v, vn, "sddl2sd:%d,r%lu:%d,e%lu,n%lu:%s:%.140s", si, H(rv), r, H(e), H(r && !(c & 8) ? n : 0), s1, s2);
    } else if (op == 17) {
        static const SECURITY_INFORMATION kSi[5] = { OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                                                     SACL_SECURITY_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
                                                     LABEL_SECURITY_INFORMATION, 0x80000000u };
        int rel = (int)(d & 1) && T2.reln;
        t2_sddl_of(rel ? (PSECURITY_DESCRIPTOR)T2.rel : (PSECURITY_DESCRIPTOR)&T2.sd, kSi[c % 5], s1, sizeof(s1));
        snprintf(v, vn, "sd2sddl:rel%d,i%lX:%s", rel, H(kSi[c % 5]), s1);
    } else if (op == 18) {
        static const WCHAR *const kAc[8] = {
            L"O:BAG:BAD:(A;;0x3;;;WD)", L"O:BAG:BAD:(D;;0x1;;;WD)(A;;0x3;;;WD)", L"O:BAG:BAD:(A;;0x3;;;WD)(D;;0x1;;;WD)",
            L"O:BAG:BAD:(A;;GR;;;BA)", L"O:BAG:BAD:", L"O:BAG:BA", L"D:(A;;GA;;;WD)", L"O:BAG:BAD:(A;;0x7;;;AU)(A;;MA;;;SY)",
        };
        static const DWORD kDes[6] = { 0x1, 0x3, GENERIC_READ, MAXIMUM_ALLOWED, 0x4, GENERIC_ALL };
        PSECURITY_DESCRIPTOR psd = NULL;
        union { PRIVILEGE_SET ps; BYTE b[64]; } pr;
        DWORD prl = (d & 3) == 3 ? 0 : sizeof(pr), granted = 0xCDCD, des = kDes[c % 6];
        BOOL st = 7;
        int ai = (int)(a % 8), tk = (int)((c >> 3) % 4);
        HANDLE h = t2_tok((uint32_t)tk);
        if (!p_ConvertStringSecurityDescriptorToSecurityDescriptorW(kAc[ai], SDDL_REVISION_1, &psd, NULL) || !psd) {
            snprintf(v, vn, "acheck:sddl%d:e%lu", ai, H(GetLastError()));
            return;
        }
        memset(&pr, 0, sizeof(pr));
        SetLastError(0);
        r = p_AccessCheck(psd, h, des, &kT2Map, &pr.ps, &prl, &granted, &st);
        e = r ? 0 : GetLastError();
        p_LocalFree(psd);
        DWORD mapped = des;
        p_MapGenericMask(&mapped, &kT2Map);
        snprintf(v, vn, "acheck:s%d,t%d,h%d,d%lX,pl%d:%d,e%lu:g%lX,st%d,pl%lu:map%lX", ai, tk, h != NULL, H(des), (d & 3) != 3, r, H(e),
                 H(r ? granted : 0), r ? st : -1, H(prl), H(mapped));
    } else {
        int s0 = (int)(a % 4), s1i = (int)(c % 4), sk = (int)(d % 4);
        PSID x = T2.sidok[s0] ? (PSID)T2.sid[s0] : NULL, y = T2.sidok[s1i] ? (PSID)T2.sid[s1i] : NULL;
        if (!x || !y) {
            /* seed the slot from the fixed table so later SD/ACL steps have SIDs to work with */
            int si = !x ? s0 : s1i;
            T2.sidok[si] = t2_sid_from(kT2Wk[(c >> 2) % 8], T2.sid[si]);
            t2_sid(T2.sidok[si] ? (PSID)T2.sid[si] : NULL, s1, sizeof(s1));
            snprintf(v, vn, "sidseed:s%d:%d:%s", si, T2.sidok[si], s1);
            return;
        }
        SetLastError(0);
        if (sk == 0) r = p_EqualSid(x, y);
        else if (sk == 1) r = p_EqualPrefixSid(x, y);
        else if (sk == 2) { BYTE cp[SECURITY_MAX_SID_SIZE]; r = p_CopySid((d & 0x10) ? 8 : sizeof(cp), cp, x); }
        else r = (BOOL)p_GetSidLengthRequired((UCHAR)(c % 20));
        e = GetLastError();
        t2_sid(x, s1, sizeof(s1));
        t2_sid(y, s2, sizeof(s2));
        snprintf(v, vn, "sidop:k%d,%d,%d:%d,e%lu:%s|%s", sk, s0, s1i, r, H(sk == 3 ? 0 : e), s1, s2);
    }
}

static void fuzz_nt_sec_tok(void)
{
    const uint64_t seed = 0x9102AC1D70CE0002ULL;
    HMODULE ma = LoadLibraryA("advapi32.dll"), mk = GetModuleHandleW(L"kernel32.dll");
    int ok;
    LOAD(ma, OpenProcessToken); LOAD(ma, OpenThreadToken); LOAD(ma, DuplicateTokenEx); LOAD(ma, SetThreadToken); LOAD(ma, ImpersonateSelf);
    LOAD(ma, RevertToSelf); LOAD(ma, GetTokenInformation); LOAD(ma, CheckTokenMembership); LOAD(ma, AdjustTokenPrivileges);
    LOAD(ma, LookupPrivilegeValueW); LOAD(ma, LookupPrivilegeNameW); LOAD(ma, CreateWellKnownSid); LOAD(ma, IsWellKnownSid);
    LOAD(ma, ConvertSidToStringSidW); LOAD(ma, ConvertStringSidToSidW); LOAD(ma, IsValidSid); LOAD(ma, GetLengthSid); LOAD(ma, CopySid);
    LOAD(ma, EqualSid); LOAD(ma, EqualPrefixSid); LOAD(ma, GetSidSubAuthorityCount); LOAD(ma, GetSidLengthRequired);
    LOAD(ma, InitializeSecurityDescriptor); LOAD(ma, SetSecurityDescriptorOwner); LOAD(ma, SetSecurityDescriptorGroup);
    LOAD(ma, SetSecurityDescriptorDacl); LOAD(ma, SetSecurityDescriptorSacl); LOAD(ma, GetSecurityDescriptorControl);
    LOAD(ma, GetSecurityDescriptorLength); LOAD(ma, IsValidSecurityDescriptor); LOAD(ma, MakeSelfRelativeSD); LOAD(ma, MakeAbsoluteSD);
    LOAD(ma, InitializeAcl); LOAD(ma, GetAclInformation); LOAD(ma, AddAccessAllowedAceEx); LOAD(ma, AddAccessDeniedAceEx);
    LOAD(ma, AddAccessAllowedAce); LOAD(ma, AddAuditAccessAceEx); LOAD(ma, AddMandatoryAce); LOAD(ma, GetAce); LOAD(ma, DeleteAce);
    LOAD(ma, FindFirstFreeAce); LOAD(ma, ConvertStringSecurityDescriptorToSecurityDescriptorW);
    LOAD(ma, ConvertSecurityDescriptorToStringSecurityDescriptorW); LOAD(ma, AccessCheck); LOAD(ma, MapGenericMask); LOAD(mk, LocalFree);
    ok = p_OpenProcessToken && p_OpenThreadToken && p_DuplicateTokenEx && p_SetThreadToken && p_ImpersonateSelf && p_RevertToSelf &&
         p_GetTokenInformation && p_CheckTokenMembership && p_AdjustTokenPrivileges && p_LookupPrivilegeValueW && p_LookupPrivilegeNameW &&
         p_CreateWellKnownSid && p_IsWellKnownSid && p_ConvertSidToStringSidW && p_ConvertStringSidToSidW && p_IsValidSid && p_GetLengthSid &&
         p_CopySid && p_EqualSid && p_EqualPrefixSid && p_GetSidSubAuthorityCount && p_GetSidLengthRequired && p_InitializeSecurityDescriptor &&
         p_SetSecurityDescriptorOwner && p_SetSecurityDescriptorGroup && p_SetSecurityDescriptorDacl && p_SetSecurityDescriptorSacl &&
         p_GetSecurityDescriptorControl && p_GetSecurityDescriptorLength && p_IsValidSecurityDescriptor && p_MakeSelfRelativeSD &&
         p_MakeAbsoluteSD && p_InitializeAcl && p_GetAclInformation && p_AddAccessAllowedAceEx && p_AddAccessDeniedAceEx &&
         p_AddAccessAllowedAce && p_AddAuditAccessAceEx && p_GetAce && p_DeleteAce && p_FindFirstFreeAce &&
         p_ConvertStringSecurityDescriptorToSecurityDescriptorW && p_ConvertSecurityDescriptorToStringSecurityDescriptorW && p_AccessCheck &&
         p_MapGenericMask && p_LocalFree;
    memset(&T2, 0, sizeof(T2));
    if (ok) {
        p_OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &T2.ptok);
        if (T2.ptok) p_DuplicateTokenEx(T2.ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &T2.imp);
        p_InitializeSecurityDescriptor(&T2.sd, SECURITY_DESCRIPTOR_REVISION);
        p_InitializeAcl((PACL)T2.acl[0], 512, ACL_REVISION);
        p_InitializeAcl((PACL)T2.acl[1], 512, ACL_REVISION);
    }
    run_domain("nt_sec_tok_acl", seed, 20, ok, "noapi", t2_step);
    if (ok) p_RevertToSelf();
    if (T2.ptok) CloseHandle(T2.ptok);
    if (T2.imp) CloseHandle(T2.imp);
    for (int i = 0; i < 2; i++) if (T2.dup[i]) CloseHandle(T2.dup[i]);
}

/* =========================================================================
 * DOMAIN 3: GDI DC state stacks, transforms, mapping modes, clipping, paths and DIBs on a memory DC (200 steps)
 * ========================================================================= */
/* A 64x48 32-bpp top-down DIB section is the only render target; pixels are logged as a hash after GdiFlush. No text
 * is drawn (font rasterisation is image-specific). Mapping-mode extents of the metric modes come from the screen DC's
 * physical size, which is fixed per runner image. Transforms are logged as float bit patterns. */
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL (WINAPI *p_DeleteDC)(HDC);
static HBITMAP (WINAPI *p_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
static HBITMAP (WINAPI *p_CreateBitmap)(int, int, UINT, UINT, const void *);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static HGDIOBJ (WINAPI *p_GetStockObject)(int);
static int (WINAPI *p_SaveDC)(HDC);
static BOOL (WINAPI *p_RestoreDC)(HDC, int);
static int (WINAPI *p_SetGraphicsMode)(HDC, int);
static int (WINAPI *p_GetGraphicsMode)(HDC);
static BOOL (WINAPI *p_SetWorldTransform)(HDC, const XFORM *);
static BOOL (WINAPI *p_GetWorldTransform)(HDC, XFORM *);
static BOOL (WINAPI *p_ModifyWorldTransform)(HDC, const XFORM *, DWORD);
static BOOL (WINAPI *p_CombineTransform)(XFORM *, const XFORM *, const XFORM *);
static int (WINAPI *p_SetMapMode)(HDC, int);
static int (WINAPI *p_GetMapMode)(HDC);
static BOOL (WINAPI *p_SetWindowOrgEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_SetViewportOrgEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_SetWindowExtEx)(HDC, int, int, SIZE *);
static BOOL (WINAPI *p_SetViewportExtEx)(HDC, int, int, SIZE *);
static BOOL (WINAPI *p_GetWindowOrgEx)(HDC, POINT *);
static BOOL (WINAPI *p_GetViewportOrgEx)(HDC, POINT *);
static BOOL (WINAPI *p_GetWindowExtEx)(HDC, SIZE *);
static BOOL (WINAPI *p_GetViewportExtEx)(HDC, SIZE *);
static BOOL (WINAPI *p_DPtoLP)(HDC, POINT *, int);
static BOOL (WINAPI *p_LPtoDP)(HDC, POINT *, int);
static int (WINAPI *p_SelectClipRgn)(HDC, HRGN);
static int (WINAPI *p_ExtSelectClipRgn)(HDC, HRGN, int);
static int (WINAPI *p_IntersectClipRect)(HDC, int, int, int, int);
static int (WINAPI *p_ExcludeClipRect)(HDC, int, int, int, int);
static int (WINAPI *p_OffsetClipRgn)(HDC, int, int);
static int (WINAPI *p_GetClipBox)(HDC, RECT *);
static int (WINAPI *p_GetClipRgn)(HDC, HRGN);
static int (WINAPI *p_GetRandomRgn)(HDC, HRGN, INT);
static BOOL (WINAPI *p_SelectClipPath)(HDC, int);
static BOOL (WINAPI *p_PtVisible)(HDC, int, int);
static HRGN (WINAPI *p_CreateRectRgn)(int, int, int, int);
static HRGN (WINAPI *p_CreateEllipticRgn)(int, int, int, int);
static HRGN (WINAPI *p_CreateRoundRectRgn)(int, int, int, int, int, int);
static HRGN (WINAPI *p_CreatePolygonRgn)(const POINT *, int, int);
static int (WINAPI *p_GetRgnBox)(HRGN, RECT *);
static DWORD (WINAPI *p_GetRegionData)(HRGN, DWORD, RGNDATA *);
static BOOL (WINAPI *p_BeginPath)(HDC);
static BOOL (WINAPI *p_EndPath)(HDC);
static BOOL (WINAPI *p_AbortPath)(HDC);
static BOOL (WINAPI *p_MoveToEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_LineTo)(HDC, int, int);
static BOOL (WINAPI *p_PolyBezierTo)(HDC, const POINT *, DWORD);
static BOOL (WINAPI *p_CloseFigure)(HDC);
static BOOL (WINAPI *p_FlattenPath)(HDC);
static BOOL (WINAPI *p_WidenPath)(HDC);
static BOOL (WINAPI *p_FillPath)(HDC);
static BOOL (WINAPI *p_StrokePath)(HDC);
static int (WINAPI *p_GetPath)(HDC, POINT *, BYTE *, int);
static HRGN (WINAPI *p_PathToRegion)(HDC);
static BOOL (WINAPI *p_GetCurrentPositionEx)(HDC, POINT *);
static BOOL (WINAPI *p_PatBlt)(HDC, int, int, int, int, DWORD);
static BOOL (WINAPI *p_Rectangle)(HDC, int, int, int, int);
static HBRUSH (WINAPI *p_CreateSolidBrush)(COLORREF);
static HPEN (WINAPI *p_CreatePen)(int, int, COLORREF);
static int (WINAPI *p_GetDIBits)(HDC, HBITMAP, UINT, UINT, void *, BITMAPINFO *, UINT);
static int (WINAPI *p_SetDIBits)(HDC, HBITMAP, UINT, UINT, const void *, const BITMAPINFO *, UINT);
static int (WINAPI *p_SetDIBitsToDevice)(HDC, int, int, DWORD, DWORD, int, int, UINT, UINT, const void *, const BITMAPINFO *, UINT);
static int (WINAPI *p_StretchDIBits)(HDC, int, int, int, int, int, int, int, int, const void *, const BITMAPINFO *, UINT, DWORD);
static int (WINAPI *p_SetStretchBltMode)(HDC, int);
static BOOL (WINAPI *p_GdiFlush)(void);

static struct {
    HDC dc;
    HBITMAP dib, old, ddb;
    DWORD *bits;
    HRGN r[3];
    HPEN pen;
    HGDIOBJ oldpen;
} G3;

static uint32_t fbits(float f)
{
    uint32_t u;
    memcpy(&u, &f, 4);
    return u;
}

static void xf_desc(const XFORM *x, char *o, size_t on)
{
    snprintf(o, on, "%08lX,%08lX,%08lX,%08lX,%08lX,%08lX", H(fbits(x->eM11)), H(fbits(x->eM12)), H(fbits(x->eM21)), H(fbits(x->eM22)),
             H(fbits(x->eDx)), H(fbits(x->eDy)));
}

static const XFORM kG3Xf[8] = {
    { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f }, { 2.0f, 0.0f, 0.0f, 0.5f, 10.0f, -5.0f }, { 0.0f, 1.0f, -1.0f, 0.0f, 40.0f, 0.0f },
    { 1.0f, 0.5f, 0.25f, 1.0f, 3.5f, 2.25f }, { 1.0f, 2.0f, 2.0f, 4.0f, 0.0f, 0.0f } /* singular */, { 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f },
    { -1.0f, 0.0f, 0.0f, -1.0f, 63.0f, 47.0f }, { 0.5f, 0.0f, 0.0f, 0.5f, 0.25f, 0.75f },
};

static void g3_rgn(HRGN h, char *o, size_t on)
{
    union { RGNDATA rd; BYTE b[8192]; } u;
    RECT bx = { 0, 0, 0, 0 };
    if (!h) { snprintf(o, on, "null"); return; }
    int t = p_GetRgnBox(h, &bx);
    DWORD need = p_GetRegionData(h, 0, NULL);
    DWORD got = need && need <= sizeof(u) ? p_GetRegionData(h, need, &u.rd) : 0;
    snprintf(o, on, "t%d,%ld,%ld,%ld,%ld,n%lu#%08X", t, (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom, H(got ? u.rd.rdh.nCount : 0),
             (unsigned)(got ? afnv(u.rd.Buffer, u.rd.rdh.nCount * sizeof(RECT)) : 0));
}

/* map mode, graphics mode, window/viewport origin and extent, clip box */
static void g3_state(char *o, size_t on)
{
    POINT wo = { 0, 0 }, vo = { 0, 0 };
    SIZE we = { 0, 0 }, ve = { 0, 0 };
    RECT cb = { 0, 0, 0, 0 };
    p_GetWindowOrgEx(G3.dc, &wo);
    p_GetViewportOrgEx(G3.dc, &vo);
    p_GetWindowExtEx(G3.dc, &we);
    p_GetViewportExtEx(G3.dc, &ve);
    int ct = p_GetClipBox(G3.dc, &cb);
    snprintf(o, on, "mm%d,gm%d,wo%ld,%ld,vo%ld,%ld,we%ld,%ld,ve%ld,%ld,cb%d:%ld,%ld,%ld,%ld", p_GetMapMode(G3.dc), p_GetGraphicsMode(G3.dc),
             (long)wo.x, (long)wo.y, (long)vo.x, (long)vo.y, (long)we.cx, (long)we.cy, (long)ve.cx, (long)ve.cy, ct, (long)cb.left, (long)cb.top,
             (long)cb.right, (long)cb.bottom);
}

static uint32_t g3_pix(void)
{
    p_GdiFlush();
    return afnv(G3.bits, 64 * 48 * 4);
}

static void g3_path(char *o, size_t on)
{
    POINT pt[128];
    BYTE ty[128];
    SetLastError(0);
    int n = p_GetPath(G3.dc, NULL, NULL, 0);
    DWORD e = n < 0 ? GetLastError() : 0;
    int got = n > 0 && n <= 128 ? p_GetPath(G3.dc, pt, ty, n) : -9;
    snprintf(o, on, "path%d,e%lu,%d#%08X", n, H(e), got, (unsigned)(got > 0 ? fnv_acc(afnv(pt, (size_t)got * sizeof(POINT)), ty, (size_t)got) : 0));
}

static void g3_bmi(BITMAPINFO *bi, int w, int h, int bpp)
{
    memset(bi, 0, sizeof(BITMAPINFOHEADER));
    bi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi->bmiHeader.biWidth = w;
    bi->bmiHeader.biHeight = h;
    bi->bmiHeader.biPlanes = 1;
    bi->bmiHeader.biBitCount = (WORD)bpp;
    bi->bmiHeader.biCompression = BI_RGB;
}

static void g3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[200];
    BOOL r = 7;
    DWORD e = 0;
    int sl = (int)(b % 3);
    int x0 = (int)(a % 80) - 8, y0 = (int)(c % 64) - 8, x1 = (int)(d % 80) - 8, y1 = (int)((d >> 7) % 64) - 8;
    if (op == 0) {
        int ret = p_SaveDC(G3.dc);
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "save:%d:%s", ret, s1);
    } else if (op == 1) {
        static const int kL[6] = { -1, 1, 0, -2, 99, 2 };
        int lv = kL[c % 6];
        SetLastError(0);
        r = p_RestoreDC(G3.dc, lv);
        e = r ? 0 : GetLastError();
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "restore:%d:%d,e%lu:%s", lv, r, H(e), s1);
    } else if (op == 2) {
        static const int kM[3] = { GM_ADVANCED, GM_COMPATIBLE, 3 };
        int ret = p_SetGraphicsMode(G3.dc, kM[c % 3]);
        XFORM x;
        memset(&x, 0, sizeof(x));
        p_GetWorldTransform(G3.dc, &x);
        xf_desc(&x, s1, sizeof(s1));
        snprintf(v, vn, "gmode:%d:%d:%s", kM[c % 3], ret, s1);
    } else if (op == 3) {
        XFORM x;
        int xi = (int)(c % 8);
        SetLastError(0);
        r = p_SetWorldTransform(G3.dc, &kG3Xf[xi]);
        e = r ? 0 : GetLastError();
        memset(&x, 0, sizeof(x));
        BOOL g = p_GetWorldTransform(G3.dc, &x);
        xf_desc(&x, s1, sizeof(s1));
        snprintf(v, vn, "setxf:%d:%d,e%lu:%d:%s", xi, r, H(e), g, s1);
    } else if (op == 4) {
        static const DWORD kMode[5] = { MWT_IDENTITY, MWT_LEFTMULTIPLY, MWT_RIGHTMULTIPLY, 4, 0 };
        XFORM x;
        int xi = (int)(c % 8);
        DWORD m = kMode[(c >> 3) % 5];
        SetLastError(0);
        r = p_ModifyWorldTransform(G3.dc, (d & 15) == 15 ? NULL : &kG3Xf[xi], m);
        e = r ? 0 : GetLastError();
        memset(&x, 0, sizeof(x));
        p_GetWorldTransform(G3.dc, &x);
        xf_desc(&x, s1, sizeof(s1));
        snprintf(v, vn, "modxf:%d,m%lu,n%d:%d,e%lu:%s", xi, H(m), (d & 15) == 15, r, H(e), s1);
    } else if (op == 5) {
        XFORM out;
        int i = (int)(c % 8), j = (int)(d % 8);
        memset(&out, 0xCD, sizeof(out));
        SetLastError(0);
        r = p_CombineTransform(&out, &kG3Xf[i], &kG3Xf[j]);
        e = r ? 0 : GetLastError();
        xf_desc(&out, s1, sizeof(s1));
        snprintf(v, vn, "combxf:%d,%d:%d,e%lu:%s", i, j, r, H(e), s1);
    } else if (op == 6) {
        static const int kMM[10] = { MM_TEXT, MM_LOMETRIC, MM_HIMETRIC, MM_LOENGLISH, MM_HIENGLISH, MM_TWIPS, MM_ISOTROPIC, MM_ANISOTROPIC, 0, 9 };
        int mm = kMM[c % 10];
        int ret = p_SetMapMode(G3.dc, mm);
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "mapmode:%d:%d:%s", mm, ret, s1);
    } else if (op == 7) {
        POINT pv = { 77, 77 };
        int vp = (int)(c & 1);
        int x = (int)(a % 200) - 100, y = (int)(d % 200) - 100;
        SetLastError(0);
        r = vp ? p_SetViewportOrgEx(G3.dc, x, y, (c & 2) ? NULL : &pv) : p_SetWindowOrgEx(G3.dc, x, y, (c & 2) ? NULL : &pv);
        e = r ? 0 : GetLastError();
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "org:v%d,%d,%d:%d,e%lu,prev%ld,%ld:%s", vp, x, y, r, H(e), (long)pv.x, (long)pv.y, s1);
    } else if (op == 8) {
        static const int kE[8] = { 1, 2, 100, -50, 0, 7, 1000, -1 };
        SIZE pv = { 77, 77 };
        int vp = (int)(c & 1), x = kE[(c >> 1) % 8], y = kE[(d >> 1) % 8];
        SetLastError(0);
        r = vp ? p_SetViewportExtEx(G3.dc, x, y, &pv) : p_SetWindowExtEx(G3.dc, x, y, &pv);
        e = r ? 0 : GetLastError();
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "ext:v%d,%d,%d:%d,e%lu,prev%ld,%ld:%s", vp, x, y, r, H(e), (long)pv.cx, (long)pv.cy, s1);
    } else if (op == 9) {
        POINT pt[3] = { { x0, y0 }, { 1000, -1000 }, { 0x3FFFFFF, 3 } };
        int to_lp = (int)(c & 1);
        SetLastError(0);
        r = to_lp ? p_DPtoLP(G3.dc, pt, (c & 2) ? 3 : 1) : p_LPtoDP(G3.dc, pt, (c & 2) ? 3 : 1);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "%s:n%d:%d,e%lu:%ld,%ld;%ld,%ld;%ld,%ld", to_lp ? "dp2lp" : "lp2dp", (c & 2) ? 3 : 1, r, H(e), (long)pt[0].x, (long)pt[0].y,
                 (long)pt[1].x, (long)pt[1].y, (long)pt[2].x, (long)pt[2].y);
    } else if (op == 10) {
        static const int kMode[6] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY, 0 };
        int mode = kMode[c % 6], ext = (int)((c >> 3) & 1), nul = (d & 7) == 7;
        HRGN h = nul ? NULL : G3.r[sl];
        SetLastError(0);
        int ret = ext ? p_ExtSelectClipRgn(G3.dc, h, mode) : p_SelectClipRgn(G3.dc, h);
        e = ret ? 0 : GetLastError();
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "selclip:x%d,m%d,s%d,n%d,h%d:%d,e%lu:%s", ext, ext ? mode : 0, sl, nul, h != NULL, ret, H(e), s1);
    } else if (op == 11) {
        int ex = (int)(c & 1);
        int ret = ex ? p_ExcludeClipRect(G3.dc, x0, y0, x1, y1) : p_IntersectClipRect(G3.dc, x0, y0, x1, y1);
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "%s:%d,%d,%d,%d:%d:%s", ex ? "exclip" : "inclip", x0, y0, x1, y1, ret, s1);
    } else if (op == 12) {
        int dx = (int)(c % 41) - 20, dy = (int)(d % 41) - 20;
        int ret = p_OffsetClipRgn(G3.dc, dx, dy);
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "offclip:%d,%d:%d:%s", dx, dy, ret, s1);
    } else if (op == 13) {
        HRGN h = p_CreateRectRgn(0, 0, 0, 0);
        int k = (int)(c % 5);
        int ret = k == 0 ? p_GetClipRgn(G3.dc, h) : p_GetRandomRgn(G3.dc, h, k);
        g3_rgn(ret == 1 ? h : NULL, s1, sizeof(s1));
        int pv = p_PtVisible(G3.dc, x0, y0);
        p_DeleteObject(h);
        snprintf(v, vn, "getclip:k%d:%d:%s:pv%d,%d,%d", k, ret, s1, x0, y0, pv);
    } else if (op == 14) {
        int k = (int)(c % 4);
        HRGN h;
        if (k == 0) h = p_CreateRectRgn(x0, y0, x1, y1);
        else if (k == 1) h = p_CreateEllipticRgn(x0, y0, x1, y1);
        else if (k == 2) h = p_CreateRoundRectRgn(x0, y0, x1, y1, 10, 6);
        else {
            POINT pt[5] = { { x0, y0 }, { x1, y0 }, { x0, y1 }, { x1, y1 }, { (x0 + x1) / 2, y0 - 5 } };
            h = p_CreatePolygonRgn(pt, 5, (c & 4) ? WINDING : ALTERNATE);
        }
        if (G3.r[sl]) p_DeleteObject(G3.r[sl]);
        G3.r[sl] = h;
        g3_rgn(h, s1, sizeof(s1));
        snprintf(v, vn, "rgn:s%d,k%d,%d,%d,%d,%d:%s", sl, k, x0, y0, x1, y1, s1);
    } else if (op == 15) {
        int k = (int)(c % 7);
        POINT cp = { -77, -77 };
        SetLastError(0);
        if (k == 0) r = p_BeginPath(G3.dc);
        else if (k == 1) r = p_MoveToEx(G3.dc, x0, y0, NULL);
        else if (k == 2) r = p_LineTo(G3.dc, x1, y1);
        else if (k == 3) { POINT bz[3] = { { x0, y1 }, { x1, y0 }, { x1, y1 } }; r = p_PolyBezierTo(G3.dc, bz, (d & 1) ? 2 : 3); }
        else if (k == 4) r = p_CloseFigure(G3.dc);
        else if (k == 5) r = p_EndPath(G3.dc);
        else r = p_AbortPath(G3.dc);
        e = r ? 0 : GetLastError();
        p_GetCurrentPositionEx(G3.dc, &cp);
        g3_path(s1, sizeof(s1));
        snprintf(v, vn, "path:k%d,%d,%d,%d,%d:%d,e%lu:cp%ld,%ld:%s", k, x0, y0, x1, y1, r, H(e), (long)cp.x, (long)cp.y, s1);
    } else if (op == 16) {
        static const int kMode[5] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY };
        int k = (int)(c % 6);
        HRGN h = NULL;
        SetLastError(0);
        if (k == 0) r = p_FlattenPath(G3.dc);
        else if (k == 1) r = p_WidenPath(G3.dc);
        else if (k == 2) { h = p_PathToRegion(G3.dc); r = h != NULL; }
        else if (k == 3) r = p_SelectClipPath(G3.dc, kMode[d % 5]);
        else if (k == 4) r = p_FillPath(G3.dc);
        else r = p_StrokePath(G3.dc);
        e = r ? 0 : GetLastError();
        g3_rgn(h, s2, sizeof(s2));
        if (h) { if (G3.r[sl]) p_DeleteObject(G3.r[sl]); G3.r[sl] = h; }
        g3_path(s1, sizeof(s1));
        snprintf(v, vn, "pathop:k%d,m%lu:%d,e%lu:%s:%s:px%08X", k, H(k == 3 ? d % 5 : 0), r, H(e), s1, s2, (unsigned)g3_pix());
    } else if (op == 17) {
        static const DWORD kRop[4] = { PATCOPY, PATINVERT, DSTINVERT, BLACKNESS };
        int k = (int)(c % 3);
        HBRUSH br = p_CreateSolidBrush(RGB(a & 0xFF, c & 0xFF, d & 0xFF));
        HGDIOBJ ob = p_SelectObject(G3.dc, br);
        if (k == 0) r = p_PatBlt(G3.dc, x0, y0, x1 - x0, y1 - y0, kRop[(d >> 4) % 4]);
        else if (k == 1) r = p_Rectangle(G3.dc, x0, y0, x1, y1);
        else { p_MoveToEx(G3.dc, x0, y0, NULL); r = p_LineTo(G3.dc, x1, y1); }
        p_SelectObject(G3.dc, ob);
        p_DeleteObject(br);
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "draw:k%d,%d,%d,%d,%d:%d:px%08X:%s", k, x0, y0, x1, y1, r, (unsigned)g3_pix(), s1);
    } else if (op == 18) {
        static const int kBpp[5] = { 32, 24, 8, 1, 0 };
        union { BITMAPINFO bi; BYTE b[sizeof(BITMAPINFOHEADER) + 256 * 4]; } u;
        static BYTE src[16 * 16 * 4], out[16 * 16 * 4 + 64];
        int bpp = kBpp[c % 5], hh = (c & 8) ? -16 : 16, start = (int)(d % 20), lines = (int)((d >> 5) % 20);
        for (int i = 0; i < (int)sizeof(src); i++) src[i] = (BYTE)(i * 3 + a);
        memset(&u, 0, sizeof(u)); /* only 2 of the 4 hashed palette entries are written at 1 bpp */
        g3_bmi(&u.bi, 16, 16, 32);
        int sret = p_SetDIBits(G3.dc, G3.ddb, 0, 16, src, &u.bi, DIB_RGB_COLORS);
        g3_bmi(&u.bi, 16, hh, bpp);
        memset(out, 0xCD, sizeof(out));
        SetLastError(0);
        int ret = p_GetDIBits(G3.dc, G3.ddb, (UINT)start, (UINT)lines, bpp ? out : NULL, &u.bi, DIB_RGB_COLORS);
        e = ret ? 0 : GetLastError();
        snprintf(v, vn, "getdib:bpp%d,h%d,s%d,n%d:set%d:%d,e%lu:hdr%ld,%ld,%u,%lu,%lu#%08X#%08X", bpp, hh, start, lines, sret, ret, H(e),
                 (long)u.bi.bmiHeader.biWidth, (long)u.bi.bmiHeader.biHeight, u.bi.bmiHeader.biBitCount, H(u.bi.bmiHeader.biSizeImage),
                 H(u.bi.bmiHeader.biCompression), (unsigned)afnv(out, sizeof(out)), (unsigned)(bpp && bpp <= 8 ? afnv(u.bi.bmiColors, 16) : 0));
    } else if (op == 19) {
        static const DWORD kRop[4] = { SRCCOPY, SRCAND, SRCINVERT, NOTSRCCOPY };
        static DWORD pat[8 * 8];
        BITMAPINFO bi;
        int k = (int)(c & 1), hh = (c & 2) ? -8 : 8;
        for (int i = 0; i < 64; i++) pat[i] = (DWORD)(i * 0x030507u + a);
        g3_bmi(&bi, 8, hh, 32);
        SetLastError(0);
        int ret;
        if (k == 0) ret = p_SetDIBitsToDevice(G3.dc, x0, y0, 8, 8, (int)(d % 4), (int)((d >> 2) % 4), (UINT)((d >> 4) % 4), (UINT)(4 + (d >> 6) % 6),
                                              pat, &bi, DIB_RGB_COLORS);
        else {
            p_SetStretchBltMode(G3.dc, COLORONCOLOR);
            ret = p_StretchDIBits(G3.dc, x0, y0, x1 - x0, y1 - y0, (int)(d % 4), (int)((d >> 2) % 4), 4 + (int)((d >> 4) % 5),
                                  4 - (int)((d >> 7) % 9), pat, &bi, DIB_RGB_COLORS, kRop[(d >> 11) % 4]);
        }
        e = ret ? 0 : GetLastError();
        snprintf(v, vn, "%s:h%d,%d,%d,%d,%d,%lu:%d,e%lu:px%08X", k ? "stretchdib" : "dib2dev", hh, x0, y0, x1, y1, H(d), ret, H(e), (unsigned)g3_pix());
    } else {
        int lv = p_SaveDC(G3.dc); /* depth probe: SaveDC returns the new level */
        BOOL rr = p_RestoreDC(G3.dc, -1);
        POINT cp = { -77, -77 };
        XFORM x;
        p_GetCurrentPositionEx(G3.dc, &cp);
        memset(&x, 0, sizeof(x));
        p_GetWorldTransform(G3.dc, &x);
        xf_desc(&x, s2, sizeof(s2));
        g3_state(s1, sizeof(s1));
        snprintf(v, vn, "state:lv%d,%d:cp%ld,%ld:%s:%s", lv, rr, (long)cp.x, (long)cp.y, s1, s2);
    }
}

static void fuzz_gdi_dc_clip_xform(void)
{
    const uint64_t seed = 0x9103D0C1C1F00003ULL;
    HMODULE mg = LoadLibraryA("gdi32.dll");
    int ok;
    char stage[48] = "noapi";
    LOAD(mg, CreateCompatibleDC); LOAD(mg, DeleteDC); LOAD(mg, CreateDIBSection); LOAD(mg, CreateBitmap); LOAD(mg, SelectObject);
    LOAD(mg, DeleteObject); LOAD(mg, GetStockObject); LOAD(mg, SaveDC); LOAD(mg, RestoreDC); LOAD(mg, SetGraphicsMode); LOAD(mg, GetGraphicsMode);
    LOAD(mg, SetWorldTransform); LOAD(mg, GetWorldTransform); LOAD(mg, ModifyWorldTransform); LOAD(mg, CombineTransform); LOAD(mg, SetMapMode);
    LOAD(mg, GetMapMode); LOAD(mg, SetWindowOrgEx); LOAD(mg, SetViewportOrgEx); LOAD(mg, SetWindowExtEx); LOAD(mg, SetViewportExtEx);
    LOAD(mg, GetWindowOrgEx); LOAD(mg, GetViewportOrgEx); LOAD(mg, GetWindowExtEx); LOAD(mg, GetViewportExtEx); LOAD(mg, DPtoLP); LOAD(mg, LPtoDP);
    LOAD(mg, SelectClipRgn); LOAD(mg, ExtSelectClipRgn); LOAD(mg, IntersectClipRect); LOAD(mg, ExcludeClipRect); LOAD(mg, OffsetClipRgn);
    LOAD(mg, GetClipBox); LOAD(mg, GetClipRgn); LOAD(mg, GetRandomRgn); LOAD(mg, SelectClipPath); LOAD(mg, PtVisible); LOAD(mg, CreateRectRgn);
    LOAD(mg, CreateEllipticRgn); LOAD(mg, CreateRoundRectRgn); LOAD(mg, CreatePolygonRgn); LOAD(mg, GetRgnBox); LOAD(mg, GetRegionData);
    LOAD(mg, BeginPath); LOAD(mg, EndPath); LOAD(mg, AbortPath); LOAD(mg, MoveToEx); LOAD(mg, LineTo); LOAD(mg, PolyBezierTo); LOAD(mg, CloseFigure);
    LOAD(mg, FlattenPath); LOAD(mg, WidenPath); LOAD(mg, FillPath); LOAD(mg, StrokePath); LOAD(mg, GetPath); LOAD(mg, PathToRegion);
    LOAD(mg, GetCurrentPositionEx); LOAD(mg, PatBlt); LOAD(mg, Rectangle); LOAD(mg, CreateSolidBrush); LOAD(mg, CreatePen); LOAD(mg, GetDIBits);
    LOAD(mg, SetDIBits); LOAD(mg, SetDIBitsToDevice); LOAD(mg, StretchDIBits); LOAD(mg, SetStretchBltMode); LOAD(mg, GdiFlush);
    ok = p_CreateCompatibleDC && p_DeleteDC && p_CreateDIBSection && p_CreateBitmap && p_SelectObject && p_DeleteObject && p_GetStockObject &&
         p_SaveDC && p_RestoreDC && p_SetGraphicsMode && p_GetGraphicsMode && p_SetWorldTransform && p_GetWorldTransform &&
         p_ModifyWorldTransform && p_CombineTransform && p_SetMapMode && p_GetMapMode && p_SetWindowOrgEx && p_SetViewportOrgEx &&
         p_SetWindowExtEx && p_SetViewportExtEx && p_GetWindowOrgEx && p_GetViewportOrgEx && p_GetWindowExtEx && p_GetViewportExtEx &&
         p_DPtoLP && p_LPtoDP && p_SelectClipRgn && p_ExtSelectClipRgn && p_IntersectClipRect && p_ExcludeClipRect && p_OffsetClipRgn &&
         p_GetClipBox && p_GetClipRgn && p_GetRandomRgn && p_SelectClipPath && p_PtVisible && p_CreateRectRgn && p_CreateEllipticRgn &&
         p_CreateRoundRectRgn && p_CreatePolygonRgn && p_GetRgnBox && p_GetRegionData && p_BeginPath && p_EndPath && p_AbortPath && p_MoveToEx &&
         p_LineTo && p_PolyBezierTo && p_CloseFigure && p_FlattenPath && p_WidenPath && p_FillPath && p_StrokePath && p_GetPath &&
         p_PathToRegion && p_GetCurrentPositionEx && p_PatBlt && p_Rectangle && p_CreateSolidBrush && p_CreatePen && p_GetDIBits &&
         p_SetDIBits && p_SetDIBitsToDevice && p_StretchDIBits && p_SetStretchBltMode && p_GdiFlush;
    memset(&G3, 0, sizeof(G3));
    if (ok) {
        BITMAPINFO bi;
        void *bits = NULL;
        G3.dc = p_CreateCompatibleDC(NULL);
        g3_bmi(&bi, 64, -48, 32);
        G3.dib = G3.dc ? p_CreateDIBSection(G3.dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0) : NULL;
        G3.bits = (DWORD *)bits;
        G3.ddb = p_CreateBitmap(16, 16, 1, 32, NULL);
        if (!G3.dib || !G3.bits || !G3.ddb) { ok = 0; snprintf(stage, sizeof(stage), "nodc:%d%d%d", G3.dc != NULL, G3.dib != NULL, G3.ddb != NULL); }
        else {
            G3.old = (HBITMAP)p_SelectObject(G3.dc, G3.dib);
            G3.pen = p_CreatePen(PS_SOLID, 3, RGB(200, 10, 90));
            G3.oldpen = p_SelectObject(G3.dc, G3.pen);
            memset(G3.bits, 0xFF, 64 * 48 * 4);
        }
    }
    run_domain("gdi_dc_clip_xform", seed, 21, ok, stage, g3_step);
    if (G3.dc) {
        if (G3.oldpen) p_SelectObject(G3.dc, G3.oldpen);
        if (G3.old) p_SelectObject(G3.dc, G3.old);
        p_DeleteDC(G3.dc);
    }
    if (G3.pen) p_DeleteObject(G3.pen);
    if (G3.dib) p_DeleteObject(G3.dib);
    if (G3.ddb) p_DeleteObject(G3.ddb);
    for (int i = 0; i < 3; i++) if (G3.r[i]) p_DeleteObject(G3.r[i]);
}

/* =========================================================================
 * 4. fuzz.u32_winpos_zorder: hidden top-level, owned and child windows. Top-level windows are never shown or
 *    activated (SWP_NOACTIVATE always, no SWP_SHOWWINDOW), so the runner's foreground state never matters; z-order is
 *    logged only as the order of the pack's own windows (foreign windows such as the thread's IME window are skipped).
 *    The window procedure records a trace of the geometry/visibility messages each step causes ("<slot><letter>").
 * ========================================================================= */
static BOOL (WINAPI *p_SetWindowPos)(HWND, HWND, int, int, int, int, UINT);
static HDWP (WINAPI *p_BeginDeferWindowPos)(int);
static HDWP (WINAPI *p_DeferWindowPos)(HDWP, HWND, HWND, int, int, int, int, UINT);
static BOOL (WINAPI *p_EndDeferWindowPos)(HDWP);
static BOOL (WINAPI *p_MoveWindow)(HWND, int, int, int, int, BOOL);
static BOOL (WINAPI *p_AdjustWindowRectEx)(RECT *, DWORD, BOOL, DWORD);
static BOOL (WINAPI *p_AdjustWindowRectExForDpi)(RECT *, DWORD, BOOL, DWORD, UINT);
static int (WINAPI *p_MapWindowPoints)(HWND, HWND, POINT *, UINT);
static BOOL (WINAPI *p_ClientToScreen)(HWND, POINT *);
static BOOL (WINAPI *p_ScreenToClient)(HWND, POINT *);
static BOOL (WINAPI *p_GetWindowRect)(HWND, RECT *);
static BOOL (WINAPI *p_GetClientRect)(HWND, RECT *);
static BOOL (WINAPI *p_GetWindowPlacement)(HWND, WINDOWPLACEMENT *);
static BOOL (WINAPI *p_SetWindowPlacement)(HWND, const WINDOWPLACEMENT *);
static BOOL (WINAPI *p_ShowWindow)(HWND, int);
static BOOL (WINAPI *p_EnableWindow)(HWND, BOOL);
static BOOL (WINAPI *p_IsWindowEnabled)(HWND);
static BOOL (WINAPI *p_IsWindowVisible)(HWND);
static BOOL (WINAPI *p_IsIconic)(HWND);
static BOOL (WINAPI *p_IsZoomed)(HWND);
static BOOL (WINAPI *p_IsWindow)(HWND);
static BOOL (WINAPI *p_IsChild)(HWND, HWND);
static HWND (WINAPI *p_GetWindow)(HWND, UINT);
static HWND (WINAPI *p_GetTopWindow)(HWND);
static HWND (WINAPI *p_SetParent)(HWND, HWND);
static HWND (WINAPI *p_GetParent)(HWND);
static HWND (WINAPI *p_GetAncestor)(HWND, UINT);
static HWND (WINAPI *p_GetDesktopWindow)(void);
static HWND (WINAPI *p_ChildWindowFromPointEx)(HWND, POINT, UINT);
static HWND (WINAPI *p_ChildWindowFromPoint)(HWND, POINT);
static HWND (WINAPI *p_RealChildWindowFromPoint)(HWND, POINT);
static LONG (WINAPI *p_SetWindowLongW)(HWND, int, LONG);
static LONG_PTR (WINAPI *p_SetWindowLongPtrX)(HWND, int, LONG_PTR); /* SetWindowLongPtrW (x64) / SetWindowLongW (x86) */
static BOOL (WINAPI *p_BringWindowToTop)(HWND);

#define W4_N 8
/* 0 A: overlapped frame, 1 B: tool popup, 2 C / 3 D: popups owned by A, 4 c0 / 5 c1: children of A, 6 c2: child of c0,
 * 7 c3: child of B; slot 8 is a fixed message-only window. */
static const struct { DWORD st, ex; int par, own, x, y, w, h; } kW4[W4_N] = {
    { WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, -1, -1, 100, 100, 400, 300 },
    { WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME, WS_EX_TOOLWINDOW, -1, -1, 520, 140, 300, 220 },
    { WS_POPUP | WS_BORDER, 0, -1, 0, 150, 150, 120, 90 },
    { WS_OVERLAPPED | WS_CAPTION, WS_EX_DLGMODALFRAME, -1, 0, 180, 170, 160, 110 },
    { WS_CHILD | WS_VISIBLE | WS_BORDER, 0, 0, -1, 10, 10, 120, 80 },
    { WS_CHILD | WS_CLIPSIBLINGS, WS_EX_CLIENTEDGE, 0, -1, 60, 40, 150, 100 },
    { WS_CHILD | WS_VISIBLE, 0, 4, -1, 5, 5, 50, 30 },
    { WS_CHILD | WS_VISIBLE | WS_CAPTION, 0, 1, -1, 0, 0, 100, 60 },
};

static struct {
    HWND w[W4_N + 1], mroot;
    int var[W4_N], creating;
    char tr[72];
    size_t tn;
} W4;

static char w4_id(HWND h)
{
    if (!h) return 'n';
    for (int i = 0; i <= W4_N; i++) if (W4.w[i] == h) return (char)('0' + i);
    if (h == p_GetDesktopWindow()) return 'D';
    if (W4.mroot && h == W4.mroot) return 'M';
    return 'x';
}

static LRESULT CALLBACK w4_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    char ch = 0;
    switch (m) {
    case WM_GETMINMAXINFO: ch = 'g'; break;
    case WM_NCCALCSIZE: ch = 'c'; break;
    case WM_WINDOWPOSCHANGING: ch = 'i'; break;
    case WM_WINDOWPOSCHANGED: ch = 'd'; break;
    case WM_MOVE: ch = 'm'; break;
    case WM_SIZE: ch = 's'; break;
    case WM_SHOWWINDOW: ch = 'w'; break;
    case WM_STYLECHANGING: ch = 'y'; break;
    case WM_STYLECHANGED: ch = 'Y'; break;
    case WM_PARENTNOTIFY: ch = 'p'; break;
    case WM_CHILDACTIVATE: ch = 'a'; break;
    case WM_ENABLE: ch = 'e'; break;
    case WM_DESTROY: ch = 'x'; break;
    case WM_NCDESTROY: ch = 'z'; break;
    default: break;
    }
    if (ch && W4.tn + 3 < sizeof(W4.tr)) {
        char id = w4_id(h);
        W4.tr[W4.tn++] = id == 'x' && W4.creating >= 0 ? (char)('0' + W4.creating) : id;
        W4.tr[W4.tn++] = ch;
        W4.tr[W4.tn] = 0;
    }
    return p_DefWindowProcW(h, m, wp, lp);
}

static void w4_create(int i)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    DWORD st = kW4[i].st, ex = kW4[i].ex;
    int v = W4.var[i];
    HWND par = kW4[i].par >= 0 ? W4.w[kW4[i].par] : kW4[i].own >= 0 ? W4.w[kW4[i].own] : NULL;
    if (v == 1) ex |= WS_EX_LAYOUTRTL;
    else if (v == 2) { if (i < 4) ex |= WS_EX_TOPMOST; else st |= WS_DISABLED; }
    else if (v == 3) ex |= WS_EX_NOPARENTNOTIFY;
    W4.creating = i;
    W4.w[i] = p_CreateWindowExW(ex, L"SW91W4", NULL, st, kW4[i].x, kW4[i].y, kW4[i].w, kW4[i].h, par, NULL, hi, NULL);
    W4.creating = -1;
}

/* Recreates every dead slot in index order (parents and owners come first), so every step starts from a full tree. */
static void w4_ensure(void)
{
    for (int i = 0; i < W4_N; i++) if (!W4.w[i] || !p_IsWindow(W4.w[i])) w4_create(i);
}

/* Own windows in z-order below `first`, foreign windows skipped; 't' marks WS_EX_TOPMOST. */
static void w4_order(HWND first, char *o, size_t on)
{
    size_t k = 0;
    int guard = 0;
    for (HWND h = first; h && guard < 4096 && k + 3 < on; h = p_GetWindow(h, GW_HWNDNEXT), guard++) {
        char id = w4_id(h);
        if (id < '0' || id > '9') continue;
        o[k++] = id;
        if (p_GetWindowLongW(h, GWL_EXSTYLE) & WS_EX_TOPMOST) o[k++] = 't';
    }
    o[k] = 0;
}

static void w4_orders(char *o, size_t on)
{
    char t[32], a[16], b[16], c0[16];
    w4_order(p_GetTopWindow(NULL), t, sizeof(t));
    w4_order(p_GetWindow(W4.w[0], GW_CHILD), a, sizeof(a));
    w4_order(p_GetWindow(W4.w[1], GW_CHILD), b, sizeof(b));
    w4_order(p_GetWindow(W4.w[4], GW_CHILD), c0, sizeof(c0));
    snprintf(o, on, "z%s/%s/%s/%s", t, a, b, c0);
}

static void w4_geo(HWND h, char *o, size_t on)
{
    RECT wr = { 0, 0, 0, 0 }, cr = { 0, 0, 0, 0 };
    BOOL g = p_GetWindowRect(h, &wr);
    p_GetClientRect(h, &cr);
    snprintf(o, on, "g%d:%ld,%ld,%ld,%ld:c%ld,%ld:v%d%d,e%d", g, (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom, (long)cr.right,
             (long)cr.bottom, (p_GetWindowLongW(h, GWL_STYLE) & WS_VISIBLE) != 0, p_IsWindowVisible(h), p_IsWindowEnabled(h));
}

static const char *w4_trace(void) { return W4.tn ? W4.tr : "-"; }

/* Parent is one of the pack's windows: only such windows get show/minimize/maximize/activation-capable calls, so a
 * child moved to the desktop never touches the runner's foreground or screen-size-dependent geometry. */
static int w4_inner(HWND h)
{
    char id = w4_id(p_GetAncestor(h, GA_PARENT));
    return id >= '0' && id <= '9';
}

/* GW_HWNDFIRST/LAST/NEXT/PREV; among desktop (or message) siblings foreign windows are skipped to the nearest own one. */
static char w4_rel(HWND h, UINT gw)
{
    HWND g = p_GetWindow(h, gw);
    if (w4_inner(h)) return w4_id(g);
    UINT step = (gw == GW_HWNDFIRST || gw == GW_HWNDNEXT) ? GW_HWNDNEXT : GW_HWNDPREV;
    for (int guard = 0; g && guard < 4096; guard++, g = p_GetWindow(g, step)) {
        char id = w4_id(g);
        if (id >= '0' && id <= '9') return id;
    }
    return 'n';
}

static HWND w4_after(uint32_t k)
{
    static const HWND kSpecial[5] = { HWND_TOP, HWND_BOTTOM, HWND_TOPMOST, HWND_NOTOPMOST, NULL };
    return k < 5 ? kSpecial[k] : W4.w[(k - 5) % W4_N];
}

static const char *w4_after_name(uint32_t k, char *o)
{
    static const char *const kName[5] = { "top", "bot", "tmost", "notm", "null" };
    if (k < 5) return kName[k];
    o[0] = (char)('0' + (k - 5) % W4_N);
    o[1] = 0;
    return o;
}

static void w4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[128], s2[128], an[4];
    int sl = (int)(a % W4_N), sl2 = (int)(b % W4_N);
    HWND h = NULL;
    DWORD e = 0;
    BOOL r = 7;
    w4_ensure();
    W4.tn = 0;
    W4.tr[0] = 0;
    h = W4.w[sl];
    if (op == 0) {
        W4.var[sl] = (int)(c % 4);
        p_DestroyWindow(h);
        W4.tn = 0;
        w4_create(sl);
        w4_ensure();
        w4_geo(W4.w[sl], s1, sizeof(s1));
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "create:%d,v%d:st%08lX,ex%08lX:%s:%s", sl, W4.var[sl], H(p_GetWindowLongW(W4.w[sl], GWL_STYLE)),
                 H(p_GetWindowLongW(W4.w[sl], GWL_EXSTYLE)), s1, s2);
    } else if (op == 1 || op == 16) {
        static const UINT kF[8] = { SWP_NOZORDER, SWP_NOSIZE, SWP_NOMOVE, SWP_FRAMECHANGED, SWP_NOOWNERZORDER, SWP_NOSENDCHANGING, SWP_NOCOPYBITS,
                                    SWP_DEFERERASE };
        uint32_t ak = c % (5 + W4_N);
        UINT f = SWP_NOACTIVATE;
        for (int i = 0; i < 8; i++) if (d & (1u << i)) f |= kF[i];
        if (sl >= 4 && (d & 0x100)) f |= (d & 0x200) ? SWP_HIDEWINDOW : SWP_SHOWWINDOW;
        if (sl >= 4 && !w4_inner(h)) f &= ~(UINT)SWP_SHOWWINDOW;
        if (op == 16) f = (f & ~(UINT)SWP_NOZORDER) | SWP_NOSIZE | SWP_NOMOVE;
        int x = (int)(b % 300) - 40, y = (int)((b >> 9) % 200) - 30, cx = (int)(c >> 4) % 260, cy = (int)((d >> 10) % 200);
        SetLastError(0);
        r = p_SetWindowPos(h, w4_after(ak), x, y, cx, cy, f);
        e = r ? 0 : GetLastError();
        w4_geo(h, s1, sizeof(s1));
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "swp:%d,%s,%d,%d,%d,%d,f%04X:%d,e%lu:%s:%s:%s", sl, w4_after_name(ak, an), x, y, cx, cy, f, r, H(e), s1, s2, w4_trace());
    } else if (op == 2) {
        static const UINT kGw[7] = { GW_HWNDFIRST, GW_HWNDLAST, GW_HWNDNEXT, GW_HWNDPREV, GW_OWNER, GW_CHILD, GW_ENABLEDPOPUP };
        char rel[16];
        for (int i = 0; i < 7; i++) rel[i] = i < 4 ? w4_rel(h, kGw[i]) : w4_id(p_GetWindow(h, kGw[i]));
        rel[7] = 0;
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "getwin:%d:%s:%s", sl, rel, s2);
    } else if (op == 3) {
        int n = 1 + (int)(c % 3), bad = (d & 7) == 7;
        HWND hw[3] = { W4.w[4 + (int)(a % 4)], W4.w[4 + (int)(b % 4)], W4.w[(int)(c % 4)] };
        int ok1 = 0, ok2 = 0, ok3 = 0;
        SetLastError(0);
        HDWP dw = p_BeginDeferWindowPos((d & 8) ? 0 : n);
        e = dw ? 0 : GetLastError();
        for (int i = 0; i < n && dw; i++) {
            UINT f = SWP_NOACTIVATE | ((d >> (4 + i)) & 1 ? SWP_NOZORDER : 0) | ((d >> (7 + i)) & 1 ? SWP_NOSIZE : 0);
            HDWP nd = p_DeferWindowPos(dw, hw[i], bad && i == n - 1 ? hw[0] : HWND_TOP, 3 + i * 7, 4 + i * 5, 40 + i * 10, 30 + i * 9, f);
            if (nd) ok1++;
            else e = GetLastError();
            dw = nd;
        }
        if (dw) { ok2 = 1; ok3 = p_EndDeferWindowPos(dw); if (!ok3) e = GetLastError(); }
        w4_geo(hw[0], s1, sizeof(s1));
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "defer:n%d,%c%c%c,b%d,z%d:%d,%d,%d,e%lu:%s:%s:%s", n, w4_id(hw[0]), w4_id(hw[1]), w4_id(hw[2]), bad, (d & 8) != 0, ok1, ok2, ok3,
                 H(e), s1, s2, w4_trace());
    } else if (op == 4) {
        int x = (int)(b % 400) - 50, y = (int)((b >> 8) % 300) - 50, cx = (int)(c % 500) - 20, cy = (int)((c >> 8) % 400) - 20;
        SetLastError(0);
        r = p_MoveWindow(h, x, y, cx, cy, (BOOL)(d & 1));
        e = r ? 0 : GetLastError();
        w4_geo(h, s1, sizeof(s1));
        snprintf(v, vn, "move:%d,%d,%d,%d,%d:%d,e%lu:%s:%s", sl, x, y, cx, cy, r, H(e), s1, w4_trace());
    } else if (op == 5) {
        static const DWORD kSt[6] = { WS_OVERLAPPEDWINDOW, WS_POPUP | WS_BORDER, WS_CAPTION | WS_THICKFRAME, WS_CHILD | WS_BORDER, WS_POPUP | WS_DLGFRAME,
                                      WS_OVERLAPPED | WS_VSCROLL | WS_HSCROLL };
        static const DWORD kEx[5] = { 0, WS_EX_CLIENTEDGE, WS_EX_TOOLWINDOW, WS_EX_DLGMODALFRAME | WS_EX_WINDOWEDGE, WS_EX_STATICEDGE | WS_EX_CLIENTEDGE };
        static const UINT kDpi[7] = { 96, 120, 144, 192, 0, 48, 0xFFFFFFFFu };
        RECT rc = { 10, 20, 210, 170 }, rd = { 10, 20, 210, 170 };
        DWORD st = kSt[b % 6], ex = kEx[c % 5];
        UINT dpi = kDpi[d % 7];
        BOOL menu = (BOOL)((d >> 3) & 1);
        DWORD e2 = 0;
        SetLastError(0);
        r = p_AdjustWindowRectEx(&rc, st, menu, ex);
        e = r ? 0 : GetLastError();
        BOOL r2 = 9;
        SetLastError(0);
        if (p_AdjustWindowRectExForDpi) { r2 = p_AdjustWindowRectExForDpi(&rd, st, menu, ex, dpi); e2 = r2 ? 0 : GetLastError(); }
        snprintf(v, vn, "adjust:st%08lX,ex%08lX,m%d,dpi%u:%d,e%lu,%ld,%ld,%ld,%ld:%d,e%lu,%ld,%ld,%ld,%ld", H(st), H(ex), menu, dpi, r, H(e), (long)rc.left,
                 (long)rc.top, (long)rc.right, (long)rc.bottom, r2, H(e2), (long)rd.left, (long)rd.top, (long)rd.right, (long)rd.bottom);
    } else if (op == 6) {
        POINT pt[3] = { { (LONG)(c % 100), (LONG)((c >> 8) % 100) }, { -5, 7 }, { 300, 200 } };
        int k = (int)(d % 3), n = 1 + (int)((d >> 2) % 3);
        HWND to = (d & 0x20) ? NULL : W4.w[sl2];
        int ret;
        SetLastError(0);
        if (k == 0) { ret = p_MapWindowPoints((d & 0x40) ? NULL : h, to, pt, (UINT)n); e = GetLastError(); }
        else if (k == 1) { ret = p_ClientToScreen(h, pt); e = ret ? 0 : GetLastError(); }
        else { ret = p_ScreenToClient(h, pt); e = ret ? 0 : GetLastError(); }
        snprintf(v, vn, "map:k%d,%d,%c,n%d,nf%d:%d(%d,%d),e%lu:%ld,%ld;%ld,%ld;%ld,%ld", k, sl, w4_id(to), n, (d & 0x40) != 0, ret, (short)LOWORD(ret),
                 (short)HIWORD(ret), H(e), (long)pt[0].x, (long)pt[0].y, (long)pt[1].x, (long)pt[1].y, (long)pt[2].x, (long)pt[2].y);
    } else if (op == 7) {
        WINDOWPLACEMENT wp;
        memset(&wp, 0xCC, sizeof(wp));
        wp.length = (c & 3) == 3 ? 0 : sizeof(wp);
        SetLastError(0);
        r = p_GetWindowPlacement(h, &wp);
        e = r ? 0 : GetLastError();
        w4_geo(h, s1, sizeof(s1));
        snprintf(v, vn, "getwp:%d,l%u:%d,e%lu:f%u,sc%u,min%ld,%ld,max%ld,%ld,n%ld,%ld,%ld,%ld:%s", sl, wp.length, r, H(e), wp.flags, wp.showCmd,
                 (long)wp.ptMinPosition.x, (long)wp.ptMinPosition.y, (long)wp.ptMaxPosition.x, (long)wp.ptMaxPosition.y, (long)wp.rcNormalPosition.left,
                 (long)wp.rcNormalPosition.top, (long)wp.rcNormalPosition.right, (long)wp.rcNormalPosition.bottom, s1);
    } else if (op == 8) {
        static const UINT kChild[6] = { SW_HIDE, SW_SHOWNA, SW_SHOWNOACTIVATE, SW_SHOWMINNOACTIVE, SW_MAXIMIZE, SW_RESTORE };
        WINDOWPLACEMENT wp, g;
        int t = sl < 4 ? (int)(a % 2) : sl; /* top-levels: only A and B, and only hidden */
        h = W4.w[t];
        memset(&wp, 0, sizeof(wp));
        wp.length = (d & 7) == 7 ? 0 : sizeof(wp);
        wp.flags = (UINT)((c >> 3) & 7) & ~WPF_ASYNCWINDOWPLACEMENT;
        wp.showCmd = t < 4 || !w4_inner(h) ? SW_HIDE : kChild[c % 6];
        wp.ptMinPosition.x = 3; wp.ptMinPosition.y = 4;
        wp.ptMaxPosition.x = -1; wp.ptMaxPosition.y = -1;
        wp.rcNormalPosition.left = (LONG)(b % 200) - 20;
        wp.rcNormalPosition.top = (LONG)((b >> 8) % 150) - 20;
        wp.rcNormalPosition.right = wp.rcNormalPosition.left + 30 + (LONG)(d % 250);
        wp.rcNormalPosition.bottom = wp.rcNormalPosition.top + 20 + (LONG)((d >> 8) % 200);
        SetLastError(0);
        r = p_SetWindowPlacement(h, &wp);
        e = r ? 0 : GetLastError();
        memset(&g, 0, sizeof(g));
        g.length = sizeof(g);
        p_GetWindowPlacement(h, &g);
        w4_geo(h, s1, sizeof(s1));
        snprintf(v, vn, "setwp:%d,l%u,f%u,sc%u:%d,e%lu:sc%u,f%u,n%ld,%ld,%ld,%ld:i%d,z%d:%s:%s", t, wp.length, wp.flags, wp.showCmd, r, H(e), g.showCmd, g.flags,
                 (long)g.rcNormalPosition.left, (long)g.rcNormalPosition.top, (long)g.rcNormalPosition.right, (long)g.rcNormalPosition.bottom, p_IsIconic(h),
                 p_IsZoomed(h), s1, w4_trace());
    } else if (op == 9) {
        static const int kCmd[11] = { SW_HIDE, SW_SHOWNA, SW_SHOWNOACTIVATE, SW_SHOW, SW_SHOWNORMAL, SW_MINIMIZE, SW_MAXIMIZE, SW_RESTORE, SW_SHOWMINNOACTIVE,
                                      99, -1 };
        int t = sl, cmd = sl < 4 || !w4_inner(h) ? SW_HIDE : kCmd[c % 11];
        SetLastError(0);
        r = p_ShowWindow(W4.w[t], cmd);
        e = GetLastError();
        w4_geo(W4.w[t], s1, sizeof(s1));
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "show:%d,%d:%d,e%lu:i%d,z%d:%s:%s:%s", t, cmd, r, H(e), p_IsIconic(W4.w[t]), p_IsZoomed(W4.w[t]), s1, s2, w4_trace());
    } else if (op == 10) {
        BOOL en = (BOOL)(c & 1);
        r = p_EnableWindow(h, en);
        char bits[W4_N + 1];
        for (int i = 0; i < W4_N; i++) bits[i] = (char)('0' + p_IsWindowEnabled(W4.w[i]));
        bits[W4_N] = 0;
        snprintf(v, vn, "enable:%d,%d:%d:%s:st%08lX:%s", sl, en, r, bits, H(p_GetWindowLongW(h, GWL_STYLE)), w4_trace());
    } else if (op == 11) {
        /* only child slots move: a reparented top-level could close an owner/parent loop */
        int k = (int)(c % 12);
        HWND np = k < W4_N ? W4.w[k] : k == 8 ? NULL : k == 9 ? HWND_MESSAGE : k == 10 ? W4.w[8] : p_GetDesktopWindow();
        sl = 4 + (int)(a % 4);
        h = W4.w[sl];
        SetLastError(0);
        HWND prev = p_SetParent(h, np);
        e = prev ? 0 : GetLastError();
        w4_geo(h, s1, sizeof(s1));
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "setparent:%d,k%d:%c,e%lu:p%c,a%c%c%c:st%08lX:%s:%s:%s", sl, k, w4_id(prev), H(e), w4_id(p_GetParent(h)), w4_id(p_GetAncestor(h, GA_PARENT)),
                 w4_id(p_GetAncestor(h, GA_ROOT)), w4_id(p_GetAncestor(h, GA_ROOTOWNER)), H(p_GetWindowLongW(h, GWL_STYLE)), s1, s2, w4_trace());
    } else if (op == 12) {
        static const UINT kGa[5] = { GA_PARENT, GA_ROOT, GA_ROOTOWNER, 0, 4 };
        HWND who = (c & 7) == 7 ? W4.w[8] : h;
        char rel[8];
        for (int i = 0; i < 5; i++) rel[i] = w4_id(p_GetAncestor(who, kGa[i]));
        rel[5] = 0;
        snprintf(v, vn, "ancestor:%c:%s:p%c:ch%d%d", w4_id(who), rel, w4_id(p_GetParent(who)), p_IsChild(W4.w[sl2], who), p_IsChild(who, W4.w[sl2]));
    } else if (op == 13) {
        static const int kPar[4] = { 0, 1, 4, 8 };
        HWND par = W4.w[kPar[c % 4]];
        POINT pt = { (LONG)(b % 420) - 20, (LONG)((b >> 8) % 320) - 20 };
        UINT f = (UINT)(d % 8);
        HWND x1 = p_ChildWindowFromPointEx(par, pt, f), x2 = p_ChildWindowFromPoint(par, pt), x3 = p_RealChildWindowFromPoint(par, pt);
        snprintf(v, vn, "cwfp:%c,%ld,%ld,f%u:%c%c%c", w4_id(par), (long)pt.x, (long)pt.y, f, w4_id(x1), w4_id(x2), w4_id(x3));
    } else if (op == 14) {
        static const DWORD kSt[6] = { WS_CAPTION, WS_THICKFRAME, WS_BORDER, WS_DISABLED, WS_CLIPSIBLINGS, WS_VSCROLL };
        static const DWORD kEx[5] = { WS_EX_CLIENTEDGE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_LAYOUTRTL, WS_EX_STATICEDGE };
        int ex = (int)(c & 1);
        DWORD bit = ex ? kEx[(c >> 1) % 5] : kSt[(c >> 1) % 6];
        LONG old = p_GetWindowLongW(h, ex ? GWL_EXSTYLE : GWL_STYLE);
        LONG nw = (d & 1) ? (LONG)((DWORD)old | bit) : (LONG)((DWORD)old & ~bit);
        if (!ex && sl < 4) nw &= ~(LONG)WS_VISIBLE;
        SetLastError(0);
        LONG ret = p_SetWindowLongW(h, ex ? GWL_EXSTYLE : GWL_STYLE, nw);
        e = GetLastError();
        if (d & 2) p_SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        w4_geo(h, s1, sizeof(s1));
        snprintf(v, vn, "setlong:%d,x%d,%08lX,%d,fc%d:ret%d,e%lu:now%08lX:%s:%s", sl, ex, H(bit), (int)(d & 1), (d & 2) != 0, ret == old, H(e),
                 H(p_GetWindowLongW(h, ex ? GWL_EXSTYLE : GWL_STYLE)), s1, w4_trace());
    } else if (op == 15) {
        /* only the owned popups C/D change owner, and only to roots A/B (or via a child of A/B): no owner loops */
        static const int kOwn[5] = { 0, 1, -1, 4, 7 };
        int k = (int)(c % 5);
        HWND no = kOwn[k] < 0 ? NULL : W4.w[kOwn[k]];
        int t = 2 + (int)(a % 2);
        if (no && kOwn[k] >= 4) {
            HWND root = p_GetAncestor(no, GA_ROOT);
            if (root != W4.w[0] && root != W4.w[1]) no = NULL; /* child moved away from A/B */
        }
        SetLastError(0);
        LONG_PTR prev = p_SetWindowLongPtrX(W4.w[t], GWLP_HWNDPARENT, (LONG_PTR)no);
        e = GetLastError();
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "owner:%d,k%d:prev%c,e%lu:own%c,ro%c:%s", t, k, w4_id((HWND)prev), H(e), w4_id(p_GetWindow(W4.w[t], GW_OWNER)),
                 w4_id(p_GetAncestor(W4.w[t], GA_ROOTOWNER)), s2);
    } else if (op == 17) {
        int t = 4 + (int)(a % 4), in = w4_inner(W4.w[t]);
        SetLastError(0);
        r = in ? p_BringWindowToTop(W4.w[t]) : 9;
        e = r ? 0 : GetLastError();
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "b2top:%d:%d,e%lu:%s:%s", t, r, H(e), s2, w4_trace());
    } else if (op == 18) {
        char alive[W4_N + 1];
        HWND old = h;
        SetLastError(0);
        r = p_DestroyWindow(h);
        e = r ? 0 : GetLastError();
        for (int i = 0; i < W4_N; i++) alive[i] = (char)('0' + p_IsWindow(W4.w[i]));
        alive[W4_N] = 0;
        RECT rc = { 1, 2, 3, 4 };
        SetLastError(0);
        BOOL g = p_GetWindowRect(old, &rc);
        DWORD e2 = GetLastError();
        SetLastError(0);
        BOOL s = p_SetWindowPos(old, NULL, 0, 0, 10, 10, SWP_NOZORDER | SWP_NOACTIVATE);
        DWORD e3 = GetLastError();
        snprintf(v, vn, "destroy:%d:%d,e%lu:%s:stale%d,e%lu,%ld;%d,e%lu:%s", sl, r, H(e), alive, g, H(e2), (long)rc.left, s, H(e3), w4_trace());
    } else if (op == 19) {
        int k = (int)(c % 5);
        HWND who = W4.w[(k == 2 || k == 3) ? 4 + (int)(a % 4) : (int)(a % 4)];
        HWND after = k == 0 ? who : k == 1 ? W4.w[4 + (int)(b % 4)] : k == 2 ? W4.w[(int)(b % 4)] : k == 3 ? HWND_TOPMOST : W4.w[7];
        SetLastError(0);
        r = p_SetWindowPos(who, after, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        e = r ? 0 : GetLastError();
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "swpodd:k%d,%c,%c:%d,e%lu:ex%08lX:%s:%s", k, w4_id(who), w4_id(after), r, H(e), H(p_GetWindowLongW(who, GWL_EXSTYLE)), s2, w4_trace());
    } else if (op == 20) {
        char bits[4 * W4_N + 1];
        for (int i = 0; i < W4_N; i++) {
            bits[i * 4] = (char)('0' + p_IsWindowVisible(W4.w[i]));
            bits[i * 4 + 1] = (char)('0' + p_IsIconic(W4.w[i]));
            bits[i * 4 + 2] = (char)('0' + p_IsZoomed(W4.w[i]));
            bits[i * 4 + 3] = (char)('0' + p_IsWindowEnabled(W4.w[i]));
        }
        bits[4 * W4_N] = 0;
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "flags:%s:%s", bits, s2);
    } else {
        uint32_t hsh = 2166136261u;
        for (int i = 0; i < W4_N; i++) {
            RECT wr = { 0, 0, 0, 0 }, cr = { 0, 0, 0, 0 };
            LONG st = p_GetWindowLongW(W4.w[i], GWL_STYLE), ex = p_GetWindowLongW(W4.w[i], GWL_EXSTYLE);
            p_GetWindowRect(W4.w[i], &wr);
            p_GetClientRect(W4.w[i], &cr);
            hsh = fnv_acc(fnv_acc(fnv_acc(fnv_acc(hsh, &wr, sizeof(wr)), &cr, sizeof(cr)), &st, sizeof(st)), &ex, sizeof(ex));
        }
        w4_geo(h, s1, sizeof(s1));
        w4_orders(s2, sizeof(s2));
        snprintf(v, vn, "state:%08X:%d:%s:%s", (unsigned)hsh, sl, s1, s2);
    }
}

static void fuzz_u32_winpos_zorder(void)
{
    const uint64_t seed = 0x9104A1D0E2D20004ULL;
    HMODULE mu = LoadLibraryA("user32.dll");
    HINSTANCE hi = GetModuleHandleW(NULL);
    int ok, wc = 0;
    char stage[48] = "noapi";
    FARPROC fp;
    LOAD(mu, RegisterClassExW); LOAD(mu, UnregisterClassW); LOAD(mu, CreateWindowExW); LOAD(mu, DestroyWindow); LOAD(mu, DefWindowProcW);
    LOAD(mu, GetWindowLongW); LOAD(mu, SetWindowPos); LOAD(mu, BeginDeferWindowPos); LOAD(mu, DeferWindowPos); LOAD(mu, EndDeferWindowPos);
    LOAD(mu, MoveWindow); LOAD(mu, AdjustWindowRectEx); LOAD(mu, AdjustWindowRectExForDpi); LOAD(mu, MapWindowPoints); LOAD(mu, ClientToScreen);
    LOAD(mu, ScreenToClient); LOAD(mu, GetWindowRect); LOAD(mu, GetClientRect); LOAD(mu, GetWindowPlacement); LOAD(mu, SetWindowPlacement);
    LOAD(mu, ShowWindow); LOAD(mu, EnableWindow); LOAD(mu, IsWindowEnabled); LOAD(mu, IsWindowVisible); LOAD(mu, IsIconic); LOAD(mu, IsZoomed);
    LOAD(mu, IsWindow); LOAD(mu, IsChild); LOAD(mu, GetWindow); LOAD(mu, GetTopWindow); LOAD(mu, SetParent); LOAD(mu, GetParent); LOAD(mu, GetAncestor);
    LOAD(mu, GetDesktopWindow); LOAD(mu, ChildWindowFromPointEx); LOAD(mu, ChildWindowFromPoint); LOAD(mu, RealChildWindowFromPoint);
    LOAD(mu, SetWindowLongW); LOAD(mu, BringWindowToTop);
#ifdef _WIN64
    fp = mu ? GetProcAddress(mu, "SetWindowLongPtrW") : NULL;
#else
    fp = mu ? GetProcAddress(mu, "SetWindowLongW") : NULL;
#endif
    memcpy(&p_SetWindowLongPtrX, &fp, sizeof(fp));
    ok = p_RegisterClassExW && p_UnregisterClassW && p_CreateWindowExW && p_DestroyWindow && p_DefWindowProcW && p_GetWindowLongW && p_SetWindowPos &&
         p_BeginDeferWindowPos && p_DeferWindowPos && p_EndDeferWindowPos && p_MoveWindow && p_AdjustWindowRectEx && p_MapWindowPoints &&
         p_ClientToScreen && p_ScreenToClient && p_GetWindowRect && p_GetClientRect && p_GetWindowPlacement && p_SetWindowPlacement && p_ShowWindow &&
         p_EnableWindow && p_IsWindowEnabled && p_IsWindowVisible && p_IsIconic && p_IsZoomed && p_IsWindow && p_IsChild && p_GetWindow &&
         p_GetTopWindow && p_SetParent && p_GetParent && p_GetAncestor && p_GetDesktopWindow && p_ChildWindowFromPointEx && p_ChildWindowFromPoint &&
         p_RealChildWindowFromPoint && p_SetWindowLongW && p_SetWindowLongPtrX && p_BringWindowToTop;
    memset(&W4, 0, sizeof(W4));
    W4.creating = -1;
    if (ok) {
        WNDCLASSEXW w;
        memset(&w, 0, sizeof(w));
        w.cbSize = sizeof(w);
        w.lpfnWndProc = w4_proc;
        w.hInstance = hi;
        w.lpszClassName = L"SW91W4";
        wc = p_RegisterClassExW(&w) != 0;
        if (wc) {
            w4_ensure();
            W4.w[W4_N] = p_CreateWindowExW(0, L"SW91W4", NULL, 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, hi, NULL);
            W4.mroot = W4.w[W4_N] ? p_GetAncestor(W4.w[W4_N], GA_PARENT) : NULL;
        }
        int all = wc && W4.w[W4_N];
        for (int i = 0; i < W4_N; i++) all = all && W4.w[i];
        if (!all) { ok = 0; snprintf(stage, sizeof(stage), "nowin:%d%d%d", wc, W4.w[0] != NULL, W4.w[W4_N] != NULL); }
    }
    run_domain("u32_winpos_zorder", seed, 22, ok, stage, w4_step);
    if (wc) {
        for (int i = W4_N; i >= 0; i--) if (W4.w[i] && p_IsWindow(W4.w[i])) p_DestroyWindow(W4.w[i]);
        p_UnregisterClassW(L"SW91W4", hi);
    }
}

/* =========================================================================
 * 5. fuzz.ole_moniker_bind: four moniker slots (item/file/class/anti/pointer/composite/parsed), the running object
 *    table (only the pack's own registrations are counted), bind contexts, HGLOBAL streams and CLSID/ProgID strings.
 *    File paths are under a nonexistent C:\sw91nx tree (never UNC: binding never touches the network). Pointer
 *    monikers hash a pointer, so slots derived from one are marked and their hash is not logged; neither are ROT
 *    cookies, times or CoCreateGuid values (only version/variant).
 * ========================================================================= */
static HRESULT (WINAPI *p_OleInitialize)(void *);
static void (WINAPI *p_OleUninitialize)(void);
static HRESULT (WINAPI *p_CreateItemMoniker)(LPCOLESTR, LPCOLESTR, IMoniker **);
static HRESULT (WINAPI *p_CreateFileMoniker)(LPCOLESTR, IMoniker **);
static HRESULT (WINAPI *p_CreateGenericComposite)(IMoniker *, IMoniker *, IMoniker **);
static HRESULT (WINAPI *p_CreatePointerMoniker)(IUnknown *, IMoniker **);
static HRESULT (WINAPI *p_CreateClassMoniker)(REFCLSID, IMoniker **);
static HRESULT (WINAPI *p_CreateAntiMoniker)(IMoniker **);
static HRESULT (WINAPI *p_MkParseDisplayName)(IBindCtx *, LPCOLESTR, ULONG *, IMoniker **);
static HRESULT (WINAPI *p_GetRunningObjectTable)(DWORD, IRunningObjectTable **);
static HRESULT (WINAPI *p_CreateBindCtx)(DWORD, IBindCtx **);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
static HRESULT (WINAPI *p_GetHGlobalFromStream)(IStream *, HGLOBAL *);
static HRESULT (WINAPI *p_OleSaveToStream)(IPersistStream *, IStream *);
static HRESULT (WINAPI *p_OleLoadFromStream)(IStream *, REFIID, void **);
static HRESULT (WINAPI *p_StringFromCLSID)(REFCLSID, LPOLESTR *);
static HRESULT (WINAPI *p_CLSIDFromString)(LPCOLESTR, CLSID *);
static HRESULT (WINAPI *p_IIDFromString)(LPCOLESTR, IID *);
static int (WINAPI *p_StringFromGUID2)(REFGUID, LPOLESTR, int);
static HRESULT (WINAPI *p_ProgIDFromCLSID)(REFCLSID, LPOLESTR *);
static HRESULT (WINAPI *p_CLSIDFromProgID)(LPCOLESTR, CLSID *);
static HRESULT (WINAPI *p_CLSIDFromProgIDEx)(LPCOLESTR, CLSID *);
static HRESULT (WINAPI *p_CoCreateGuid)(GUID *);
static void (WINAPI *p_CoTaskMemFree)(void *);

static const GUID SW_IID_IUnknown = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_IClassFactory = { 0x00000001, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_IStorage5 = { 0x0000000B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_IStream = { 0x0000000C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_IMoniker = { 0x0000000F, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kM5Clsid[6] = {
    { 0x00000323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } },                           /* StdGlobalInterfaceTable */
    { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } }, /* Scripting.Dictionary */
    { 0x13709620, 0xC279, 0x11CE, { 0xA4, 0x9E, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } }, /* Shell.Application */
    { 0x88D96A05, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } }, /* DOMDocument60 */
    { 0x5191A001, 0x91A0, 0x4E1D, { 0x9A, 0x0C, 0x5B, 0x1E, 0x20, 0x91, 0x9A, 0x01 } }, /* unregistered */
    { 0x00000303, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } },                           /* FileMoniker */
};

/* The pack's own COM object: IUnknown only, so ROT/bind-context marshaling uses the standard stub. */
typedef struct { const IUnknownVtbl *lpVtbl; LONG ref; } M5OBJ;
static HRESULT STDMETHODCALLTYPE m5o_qi(IUnknown *o, REFIID riid, void **pv)
{
    if (!pv) return E_POINTER;
    if (memcmp(riid, &SW_IID_IUnknown, sizeof(GUID))) { *pv = NULL; return E_NOINTERFACE; }
    *pv = o;
    InterlockedIncrement(&((M5OBJ *)o)->ref);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE m5o_addref(IUnknown *o) { return (ULONG)InterlockedIncrement(&((M5OBJ *)o)->ref); }
static ULONG STDMETHODCALLTYPE m5o_release(IUnknown *o) { return (ULONG)InterlockedDecrement(&((M5OBJ *)o)->ref); }
static const IUnknownVtbl kM5ObjVtbl = { m5o_qi, m5o_addref, m5o_release };
static M5OBJ g_m5obj = { &kM5ObjVtbl, 1 }, g_m5obj2 = { &kM5ObjVtbl, 1 };

#define M5_SLOTS 4
#define M5_REGS 4
static struct {
    IMoniker *m[M5_SLOTS];
    int ptr[M5_SLOTS]; /* derived from a pointer moniker */
    IRunningObjectTable *rot;
    IBindCtx *bc;
    IStream *stm, *clone;
    ULONG def; /* bytes of the shared HGLOBAL written by the pack: growth past them is uninitialised heap memory */
    DWORD reg[M5_REGS], lastrevoked;
    int regslot[M5_REGS];
} M5;

static const WCHAR *const kM5File[7] = { L"C:\\sw91nx\\a\\b.txt", L"C:\\sw91nx\\a\\c.doc", L"..\\up\\x.bin", L"rel\\y.txt", L"C:\\",
                                         L"C:\\sw91nx\\..\\sw91nx\\d e.txt", L"" };
static const WCHAR *const kM5Item[6][2] = { { L"!", L"item1" }, { L"!", L"ITEM1" }, { L"/", L"x" }, { L"", L"plain" }, { L"!", L"" }, { L"\\", L"sub" } };
static const WCHAR *const kM5Parse[10] = {
    L"clsid:00000323-0000-0000-C000-000000000046:", L"clsid:{00000323-0000-0000-C000-000000000046}", L"C:\\sw91nx\\dir\\file.txt",
    L"C:\\sw91nx\\file.txt!item1!item2", L"!item", L"", L"new:00000323-0000-0000-C000-000000000046", L"..\\rel\\a.txt",
    L"clsid:5191A001-91A0-4E1D-9A0C-5B1E20919A01:!x", L"C:\\sw91nx\\a\\b.txt",
};

static void m5_guid(const GUID *g, char *o, size_t on)
{
    WCHAR w[48];
    int n = p_StringFromGUID2(g, w, 48);
    w2a(w, (size_t)(n > 0 ? n : 0), o, on);
}

static void m5_dn(IMoniker *m, IMoniker *left, char *o, size_t on)
{
    LPOLESTR s = NULL;
    char t[96];
    if (!m) { snprintf(o, on, "null"); return; }
    HRESULT hr = m->lpVtbl->GetDisplayName(m, M5.bc, left, &s);
    norm_w(SUCCEEDED(hr) ? s : NULL, 0, t, sizeof(t));
    if (s) p_CoTaskMemFree(s);
    snprintf(o, on, "%08lX:%s", H(hr), t);
}

/* MKSYS kind, class id tail, display name, and hash unless pointer-derived */
static void m5_desc(IMoniker *m, int ptr, char *o, size_t on)
{
    DWORD sys = 99, hs = 0;
    CLSID cl;
    char dn[128], cs[48];
    if (!m) { snprintf(o, on, "null"); return; }
    HRESULT h1 = m->lpVtbl->IsSystemMoniker(m, &sys);
    memset(&cl, 0, sizeof(cl));
    HRESULT h2 = m->lpVtbl->GetClassID(m, &cl);
    HRESULT h3 = ptr ? E_ABORT : m->lpVtbl->Hash(m, &hs);
    m5_guid(&cl, cs, sizeof(cs));
    m5_dn(m, NULL, dn, sizeof(dn));
    snprintf(o, on, "sys%08lX/%lu,cl%08lX/%.9s,h%08lX/%08lX,p%d,dn%s", H(h1), H(sys), H(h2), cs + 1, H(h3), H(hs), ptr, dn);
}

static void m5_put(int k, IMoniker *m, int ptr)
{
    if (!m) return;
    com_clear((void **)&M5.m[k]);
    M5.m[k] = m;
    M5.ptr[k] = ptr;
}

static HRESULT m5_make(uint32_t kind, uint32_t sel, int s1, int s2, IMoniker **out, int *ptr, ULONG *eaten)
{
    HRESULT hr;
    *out = NULL;
    *ptr = 0;
    switch (kind) {
    case 0: return p_CreateItemMoniker(kM5Item[sel % 6][0], kM5Item[sel % 6][1], out);
    case 1: return p_CreateFileMoniker(kM5File[sel % 7], out);
    case 2: return p_CreateClassMoniker(&kM5Clsid[sel % 6], out);
    case 3: return p_CreateAntiMoniker(out);
    case 4: *ptr = 1; return p_CreatePointerMoniker((IUnknown *)((sel & 1) ? &g_m5obj2 : &g_m5obj), out);
    case 5:
        *ptr = M5.ptr[s1] | M5.ptr[s2];
        return p_CreateGenericComposite((sel & 3) == 3 ? NULL : M5.m[s1], (sel & 3) == 2 ? NULL : M5.m[s2], out);
    default:
        hr = p_MkParseDisplayName(M5.bc, kM5Parse[sel % 10], eaten, out);
        return hr;
    }
}

static void m5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[160];
    int k = (int)(a % M5_SLOTS), k2 = (int)(b % M5_SLOTS), dst = (int)(d % M5_SLOTS);
    IMoniker *m = M5.m[k], *m2 = M5.m[k2], *out = NULL;
    HRESULT hr = E_FAIL;
    if (op <= 1) {
        uint32_t kind = op == 0 ? c % 6 : 6;
        ULONG eaten = 0xCDCD;
        int ptr = 0;
        hr = m5_make(kind, (uint32_t)(c >> 3), k, k2, &out, &ptr, &eaten);
        m5_desc(out, ptr, s1, sizeof(s1));
        m5_put(dst, out, ptr);
        snprintf(v, vn, "make:k%lu,s%lu,%d,%d->%d:%08lX,e%lu:%s", H(kind), H((c >> 3) % 10), k, k2, dst, H(hr), H(eaten), s1);
    } else if (op == 2) {
        int left = (int)(c & 1);
        m5_dn(m, left ? m2 : NULL, s1, sizeof(s1));
        snprintf(v, vn, "dispname:%d,l%d:%s", k, left ? k2 : -1, s1);
    } else if (op == 3) {
        BOOL only = (BOOL)(c & 1);
        if (!m) { snprintf(v, vn, "compose:empty"); return; }
        hr = m->lpVtbl->ComposeWith(m, (c & 6) == 6 ? NULL : m2, only, &out);
        m5_desc(out, M5.ptr[k] | M5.ptr[k2], s1, sizeof(s1));
        m5_put(dst, out, M5.ptr[k] | M5.ptr[k2]);
        snprintf(v, vn, "compose:%d,%d,o%d,n%d->%d:%08lX:%s", k, k2, only, (c & 6) == 6, dst, H(hr), s1);
    } else if (op == 4) {
        if (!m) { snprintf(v, vn, "inverse:empty"); return; }
        hr = m->lpVtbl->Inverse(m, &out);
        m5_desc(out, M5.ptr[k], s1, sizeof(s1));
        m5_put(dst, out, M5.ptr[k]);
        snprintf(v, vn, "inverse:%d->%d:%08lX:%s", k, dst, H(hr), s1);
    } else if (op == 5) {
        static const DWORD kHow[5] = { MKRREDUCE_ONE, MKRREDUCE_TOUSER, MKRREDUCE_THROUGHUSER, MKRREDUCE_ALL, 7 };
        IMoniker *left = NULL;
        DWORD how = kHow[c % 5];
        int wl = (int)((c >> 3) & 1);
        if (!m) { snprintf(v, vn, "reduce:empty"); return; }
        int ptr = M5.ptr[k] | (wl ? M5.ptr[k2] : 0);
        if (wl && m2) { left = m2; left->lpVtbl->AddRef(left); }
        hr = m->lpVtbl->Reduce(m, M5.bc, how, wl ? &left : NULL, &out);
        m5_desc(out, ptr, s1, sizeof(s1));
        m5_dn(left, NULL, s2, sizeof(s2));
        com_rel(left);
        snprintf(v, vn, "reduce:%d,h%08lX,l%d:%08lX:%s:left%s:same%d", k, H(how), wl, H(hr), s1, s2, out == m);
        m5_put(dst, out, ptr);
    } else if (op == 6) {
        if (!m) { snprintf(v, vn, "prefix:empty"); return; }
        hr = m->lpVtbl->CommonPrefixWith(m, (c & 7) == 7 ? NULL : m2, &out);
        m5_desc(out, M5.ptr[k] | M5.ptr[k2], s1, sizeof(s1));
        m5_put(dst, out, M5.ptr[k] | M5.ptr[k2]);
        snprintf(v, vn, "prefix:%d,%d,n%d:%08lX:%s", k, k2, (c & 7) == 7, H(hr), s1);
    } else if (op == 7) {
        if (!m) { snprintf(v, vn, "relpath:empty"); return; }
        hr = m->lpVtbl->RelativePathTo(m, (c & 7) == 7 ? NULL : m2, &out);
        m5_desc(out, M5.ptr[k] | M5.ptr[k2], s1, sizeof(s1));
        m5_put(dst, out, M5.ptr[k] | M5.ptr[k2]);
        snprintf(v, vn, "relpath:%d,%d,n%d:%08lX:%s", k, k2, (c & 7) == 7, H(hr), s1);
    } else if (op == 8) {
        DWORD h1 = 0, h2 = 0;
        if (!m || !m2) { snprintf(v, vn, "equal:empty"); return; }
        HRESULT e1 = m->lpVtbl->IsEqual(m, m2), e2 = m2->lpVtbl->IsEqual(m2, m), e3 = m->lpVtbl->IsEqual(m, NULL);
        HRESULT x1 = M5.ptr[k] ? E_ABORT : m->lpVtbl->Hash(m, &h1), x2 = M5.ptr[k2] ? E_ABORT : m2->lpVtbl->Hash(m2, &h2);
        snprintf(v, vn, "equal:%d,%d:%08lX,%08lX,%08lX:h%08lX/%08lX,%08lX/%08lX,same%d", k, k2, H(e1), H(e2), H(e3), H(x1), H(h1), H(x2), H(h2),
                 SUCCEEDED(x1) && SUCCEEDED(x2) && h1 == h2);
    } else if (op == 9) {
        IEnumMoniker *en = NULL;
        IMoniker *it[8];
        ULONG got = 0;
        char names[160];
        size_t nk = 0;
        if (!m) { snprintf(v, vn, "enum:empty"); return; }
        hr = m->lpVtbl->Enum(m, (BOOL)(c & 1), &en);
        names[0] = 0;
        HRESULT hn = en ? en->lpVtbl->Next(en, 8, it, &got) : E_POINTER;
        for (ULONG i = 0; i < got && i < 8; i++) {
            char t[48];
            m5_dn(it[i], NULL, t, sizeof(t));
            nk += (size_t)snprintf(names + nk, nk < sizeof(names) ? sizeof(names) - nk : 0, "%s;", t);
            if (nk >= sizeof(names)) nk = sizeof(names) - 1;
            com_rel(it[i]);
        }
        com_rel(en);
        snprintf(v, vn, "enum:%d,f%d:%08lX,e%d:%08lX,n%lu:%s", k, (int)(c & 1), H(hr), en != NULL, H(hn), H(got), names);
    } else if (op == 10) {
        static const DWORD kFl[4] = { 0, ROTFLAGS_REGISTRATIONKEEPSALIVE, ROTFLAGS_ALLOWANYCLIENT, ROTFLAGS_REGISTRATIONKEEPSALIVE | 4 };
        int r = (int)(c % M5_REGS);
        DWORD fl = kFl[(c >> 2) % 4], cookie = 0;
        IUnknown *obj = (IUnknown *)((d & 0x10) ? &g_m5obj2 : &g_m5obj);
        if (!m) { snprintf(v, vn, "rotreg:empty"); return; }
        if (M5.reg[r]) { M5.rot->lpVtbl->Revoke(M5.rot, M5.reg[r]); M5.reg[r] = 0; }
        M5.lastrevoked = 0; /* a new registration may reuse the old cookie */
        hr = M5.rot->lpVtbl->Register(M5.rot, fl, (d & 0x20) ? NULL : obj, m, &cookie);
        if (SUCCEEDED(hr) && cookie) { M5.reg[r] = cookie; M5.regslot[r] = k; }
        snprintf(v, vn, "rotreg:%d,r%d,f%lu,o%d,n%d:%08lX,c%d", k, r, H(fl), (d & 0x10) != 0, (d & 0x20) != 0, H(hr), cookie != 0);
    } else if (op == 11) {
        int r = (int)(c % M5_REGS), stale = (int)((c >> 2) & 1) && M5.lastrevoked;
        DWORD ck = stale ? M5.lastrevoked : M5.reg[r];
        hr = ck ? M5.rot->lpVtbl->Revoke(M5.rot, ck) : M5.rot->lpVtbl->Revoke(M5.rot, 0);
        if (!stale && M5.reg[r]) { M5.lastrevoked = M5.reg[r]; M5.reg[r] = 0; }
        else if (stale) M5.lastrevoked = 0; /* never revoke an old cookie twice: it may be reissued */
        snprintf(v, vn, "rotrevoke:r%d,st%d,z%d:%08lX", r, stale, ck == 0, H(hr));
    } else if (op == 12) {
        IUnknown *got = NULL;
        if (!m) { snprintf(v, vn, "rotget:empty"); return; }
        HRESULT h1 = M5.rot->lpVtbl->IsRunning(M5.rot, m);
        HRESULT h2 = M5.rot->lpVtbl->GetObject(M5.rot, m, &got);
        HRESULT h3 = m->lpVtbl->IsRunning(m, M5.bc, NULL, NULL);
        FILETIME ft;
        HRESULT h4 = M5.rot->lpVtbl->GetTimeOfLastChange(M5.rot, m, &ft);
        int who = !got ? 0 : got == (IUnknown *)&g_m5obj ? 1 : got == (IUnknown *)&g_m5obj2 ? 2 : 3;
        com_rel(got);
        snprintf(v, vn, "rotget:%d:%08lX,%08lX,o%d,%08lX,t%08lX", k, H(h1), H(h2), who, H(h3), H(h4));
    } else if (op == 13) {
        IEnumMoniker *en = NULL;
        IMoniker *it = NULL;
        ULONG got = 0;
        int own[M5_SLOTS] = { 0, 0, 0, 0 }, total = 0;
        hr = M5.rot->lpVtbl->EnumRunning(M5.rot, &en);
        /* foreign entries that fail to unmarshal are skipped, never counted: only the pack's own entries are logged */
        for (int guard = 0; en && guard < 4096; guard++) {
            HRESULT hn = en->lpVtbl->Next(en, 1, &it, &got);
            if (hn == S_FALSE || (hn == S_OK && !it)) break;
            if (hn != S_OK) continue;
            for (int i = 0; i < M5_SLOTS; i++) if (M5.m[i] && M5.m[i]->lpVtbl->IsEqual(M5.m[i], it) == S_OK) { own[i]++; total++; }
            com_clear((void **)&it);
        }
        com_rel(en);
        int live = 0;
        for (int i = 0; i < M5_REGS; i++) live += M5.reg[i] != 0;
        snprintf(v, vn, "rotenum:%08lX:own%d,%d,%d,%d,t%d:live%d", H(hr), own[0], own[1], own[2], own[3], total, live);
    } else if (op == 14) {
        int sk = (int)(c % 9);
        ULARGE_INTEGER np;
        LARGE_INTEGER mv;
        STATSTG st;
        HGLOBAL hg = NULL;
        BYTE buf[64], first[8];
        ULONG n = 0, pos = 0;
        char fx[24];
        np.QuadPart = 0;
        if (M5.stm && sk >= 1 && sk <= 6) {
            LARGE_INTEGER z;
            z.QuadPart = 0;
            IStream *ps = sk == 3 && (d & 1) && M5.clone ? M5.clone : M5.stm;
            if (ps) ps->lpVtbl->Seek(ps, z, STREAM_SEEK_CUR, &np);
            pos = np.LowPart;
            np.QuadPart = 0;
        }
        if (!M5.stm || sk == 0) {
            com_clear((void **)&M5.clone);
            com_clear((void **)&M5.stm);
            ULONG osz = 10 + (ULONG)((d >> 1) % 40);
            HGLOBAL own = (d & 1) ? GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, osz) : NULL;
            hr = p_CreateStreamOnHGlobal(own, TRUE, &M5.stm);
            if (FAILED(hr) && own) GlobalFree(own);
            M5.def = SUCCEEDED(hr) && own ? osz : 0;
        } else if (sk == 1) {
            for (int i = 0; i < (int)sizeof(buf); i++) buf[i] = (BYTE)(i * 7 + b);
            hr = M5.stm->lpVtbl->Write(M5.stm, buf, 1 + (ULONG)(d % 64), &n);
            if (pos <= M5.def && pos + n > M5.def) M5.def = pos + n;
        } else if (sk == 2) {
            static const DWORD kOr[4] = { STREAM_SEEK_SET, STREAM_SEEK_CUR, STREAM_SEEK_END, 3 };
            mv.QuadPart = (LONGLONG)(d % 200) - 60;
            hr = M5.stm->lpVtbl->Seek(M5.stm, mv, kOr[(d >> 8) % 4], &np);
        } else if (sk == 3) {
            memset(buf, 0, sizeof(buf));
            hr = (d & 1) && M5.clone ? M5.clone->lpVtbl->Read(M5.clone, buf, (ULONG)(d % 64), &n) : M5.stm->lpVtbl->Read(M5.stm, buf, (ULONG)(d % 64), &n);
            n = n <= sizeof(buf) ? n : 0;
            snprintf(fx, sizeof(fx), "#%08X", (unsigned)afnv(buf, pos >= M5.def ? 0 : n < M5.def - pos ? n : M5.def - pos));
        } else if (sk == 4) {
            ULARGE_INTEGER sz;
            sz.QuadPart = d % 300;
            hr = M5.stm->lpVtbl->SetSize(M5.stm, sz);
            if (SUCCEEDED(hr) && sz.LowPart < M5.def) M5.def = sz.LowPart;
        } else if (sk == 5) {
            com_clear((void **)&M5.clone);
            hr = M5.stm->lpVtbl->Clone(M5.stm, &M5.clone);
        } else if (sk == 6) {
            ULARGE_INTEGER cb, rd, wr, cp;
            LARGE_INTEGER z;
            z.QuadPart = 0;
            cp.QuadPart = 0;
            cb.QuadPart = d % 100;
            rd.QuadPart = wr.QuadPart = 0xCDCD;
            if (M5.clone) M5.clone->lpVtbl->Seek(M5.clone, z, STREAM_SEEK_CUR, &cp);
            hr = M5.clone ? M5.stm->lpVtbl->CopyTo(M5.stm, M5.clone, cb, &rd, &wr) : E_POINTER;
            n = (ULONG)rd.QuadPart;
            np.QuadPart = wr.QuadPart;
            /* stm and clone share one HGLOBAL: a copy from defined bytes extends def, anything else truncates it */
            if (SUCCEEDED(hr) && wr.LowPart) {
                if (pos + n <= M5.def && cp.LowPart <= M5.def) { if (cp.LowPart + wr.LowPart > M5.def) M5.def = cp.LowPart + wr.LowPart; }
                else if (cp.LowPart < M5.def) M5.def = cp.LowPart;
            }
        } else if (sk == 7) {
            ULARGE_INTEGER off, cb;
            off.QuadPart = 0;
            cb.QuadPart = 4;
            hr = (d & 1) ? M5.stm->lpVtbl->LockRegion(M5.stm, off, cb, LOCK_WRITE) : M5.stm->lpVtbl->Commit(M5.stm, STGC_DEFAULT);
        } else {
            hr = M5.stm->lpVtbl->Revert(M5.stm);
        }
        if (sk != 3) fx[0] = 0;
        memset(&st, 0, sizeof(st));
        HRESULT hs = M5.stm ? M5.stm->lpVtbl->Stat(M5.stm, &st, STATFLAG_NONAME) : E_POINTER;
        HRESULT hg2 = M5.stm ? p_GetHGlobalFromStream(M5.stm, &hg) : E_POINTER;
        SIZE_T gs = hg ? GlobalSize(hg) : 0;
        BYTE *pb = hg ? (BYTE *)GlobalLock(hg) : NULL;
        size_t dl = M5.def;
        if (dl > st.cbSize.QuadPart) dl = (size_t)st.cbSize.QuadPart;
        if (dl > gs) dl = gs;
        memset(first, 0, sizeof(first));
        if (pb) memcpy(first, pb, dl < 8 ? dl : 8);
        uint32_t ch = pb ? afnv(pb, dl) : 0;
        if (pb) GlobalUnlock(hg);
        hex64(first, s2, sizeof(s2));
        snprintf(v, vn, "stream:k%d,%lu:%08lX,n%lu,p%lu%s:st%08lX,t%lu,sz%lu:hg%08lX,gs%lu,def%lu,%s#%08X", sk, H(d % 300), H(hr), H(n), H(np.LowPart), fx,
                 H(hs), H(st.type), H(st.cbSize.LowPart), H(hg2), H((unsigned long)gs), H((unsigned long)dl), s2, (unsigned)ch);
    } else if (op == 15) {
        IStream *s = NULL;
        HGLOBAL hg = NULL;
        ULARGE_INTEGER mx;
        LARGE_INTEGER z;
        IMoniker *back = NULL;
        uint32_t sh = 0;
        SIZE_T gs = 0;
        if (!m) { snprintf(v, vn, "save:empty"); return; }
        mx.QuadPart = 0;
        HRESULT h0 = m->lpVtbl->GetSizeMax(m, &mx);
        HRESULT h1 = p_CreateStreamOnHGlobal(NULL, TRUE, &s);
        HRESULT h2 = s ? p_OleSaveToStream((c & 7) == 7 ? NULL : (IPersistStream *)m, s) : E_POINTER;
        if (s && SUCCEEDED(p_GetHGlobalFromStream(s, &hg)) && hg) {
            STATSTG st;
            memset(&st, 0, sizeof(st));
            s->lpVtbl->Stat(s, &st, STATFLAG_NONAME);
            BYTE *pb = (BYTE *)GlobalLock(hg);
            gs = (SIZE_T)st.cbSize.QuadPart;
            if (pb) { sh = afnv(pb, gs <= GlobalSize(hg) ? gs : 0); GlobalUnlock(hg); }
        }
        z.QuadPart = 0;
        if (s) s->lpVtbl->Seek(s, z, STREAM_SEEK_SET, NULL);
        HRESULT h3 = s ? p_OleLoadFromStream(s, &SW_IID_IMoniker, (void **)&back) : E_POINTER;
        HRESULT h4 = back && m ? back->lpVtbl->IsEqual(back, m) : E_POINTER;
        m5_dn(back, NULL, s1, sizeof(s1));
        com_rel(back);
        com_rel(s);
        snprintf(v, vn, "save:%d,n%d:max%08lX/%lu:%08lX,%08lX,sz%lu#%08X:load%08lX,eq%08lX:%s", k, (c & 7) == 7, H(h0), H(mx.LowPart), H(h1), H(h2), H((unsigned long)gs),
                 (unsigned)sh, H(h3), H(h4), s1);
    } else if (op == 16) {
        static const DWORD kCb[5] = { sizeof(BIND_OPTS), sizeof(BIND_OPTS2), sizeof(BIND_OPTS3), 0, sizeof(BIND_OPTS3) + 16 };
        union { BIND_OPTS3 o3; BYTE b[sizeof(BIND_OPTS3) + 16]; } u;
        int sk = (int)(c % 6);
        IUnknown *got = NULL;
        if (sk == 0) {
            memset(&u, 0, sizeof(u));
            u.o3.cbStruct = kCb[(c >> 3) % 5];
            u.o3.grfFlags = (DWORD)(d & 3);
            u.o3.grfMode = (DWORD)((d >> 2) & 0x12);
            hr = M5.bc->lpVtbl->SetBindOptions(M5.bc, (BIND_OPTS *)&u.o3);
        }
        memset(&u, 0xCC, sizeof(u));
        u.o3.cbStruct = kCb[(d >> 4) % 5];
        HRESULT hg = M5.bc->lpVtbl->GetBindOptions(M5.bc, (BIND_OPTS *)&u.o3);
        if (sk == 1) hr = M5.bc->lpVtbl->RegisterObjectParam(M5.bc, (d & 1) ? (LPOLESTR)L"SW91Key" : (LPOLESTR)L"sw91key", (IUnknown *)&g_m5obj);
        else if (sk == 2) hr = M5.bc->lpVtbl->RevokeObjectParam(M5.bc, (d & 1) ? (LPOLESTR)L"SW91Key" : (LPOLESTR)L"other");
        else if (sk == 3) hr = M5.bc->lpVtbl->RegisterObjectBound(M5.bc, (IUnknown *)&g_m5obj2);
        else if (sk == 4) hr = M5.bc->lpVtbl->RevokeObjectBound(M5.bc, (IUnknown *)&g_m5obj2);
        else if (sk == 5) hr = M5.bc->lpVtbl->ReleaseBoundObjects(M5.bc);
        HRESULT ho = M5.bc->lpVtbl->GetObjectParam(M5.bc, (LPOLESTR)L"SW91KEY", &got);
        int who = !got ? 0 : got == (IUnknown *)&g_m5obj ? 1 : 2;
        com_rel(got);
        IEnumString *es = NULL;
        HRESULT he = M5.bc->lpVtbl->EnumObjectParam(M5.bc, &es);
        com_rel(es);
        /* the locale is logged by origin, never as the runner's LCID */
        LCID lc = u.o3.cbStruct >= sizeof(BIND_OPTS2) ? u.o3.locale : 0;
        char lcs = lc == 0 ? '0' : lc == 0xCCCCCCCCu ? 'c' : lc == LOCALE_SYSTEM_DEFAULT ? 's' : lc == LOCALE_USER_DEFAULT ? 'u' : lc == GetThreadLocale() ? 't' :
                   lc == GetUserDefaultLCID() ? 'U' : lc == GetSystemDefaultLCID() ? 'S' : '?';
        snprintf(v, vn, "bindctx:k%d:%08lX:get%08lX,cb%lu,f%lu,m%lu,dl%lu,cc%lu,lc%c:par%08lX,o%d:enum%08lX", sk, H(hr), H(hg), H(u.o3.cbStruct), H(u.o3.grfFlags),
                 H(u.o3.grfMode), H(u.o3.dwTickCountDeadline), H(u.o3.cbStruct >= sizeof(BIND_OPTS2) ? u.o3.dwClassContext : 0), lcs, H(ho), who, H(he));
    } else if (op == 17) {
        static const WCHAR *const kS[10] = { L"{EE09B103-97E0-11CF-978F-00A02463E06F}", L"{ee09b103-97e0-11cf-978f-00a02463e06f}",
                                             L"EE09B103-97E0-11CF-978F-00A02463E06F", L"{EE09B103-97E0-11CF-978F-00A02463E06F}x", L"Scripting.Dictionary",
                                             L"", NULL, L"{00000000-0000-0000-0000-000000000000}", L"{EE09B103-97E0-11CF-978F-00A02463E06F",
                                             L"{EE09B103-97E0-11CF-978F-00A02463E06G}" };
        int si = (int)(c % 10);
        CLSID g1, g2;
        char t1[48], t2[48];
        memset(&g1, 0xAB, sizeof(g1));
        memset(&g2, 0xAB, sizeof(g2));
        HRESULT h1 = p_CLSIDFromString(kS[si], &g1);
        HRESULT h2 = kS[si] ? p_IIDFromString(kS[si], &g2) : E_INVALIDARG;
        m5_guid(&g1, t1, sizeof(t1));
        m5_guid(&g2, t2, sizeof(t2));
        snprintf(v, vn, "clsidstr:%d:%08lX,%s:%08lX,%s", si, H(h1), t1, H(h2), t2);
    } else if (op == 18) {
        static const WCHAR *const kP[8] = { L"Scripting.Dictionary", L"Shell.Application", L"WScript.Shell", L"Msxml2.DOMDocument.6.0", L"Msxml2.DOMDocument",
                                            L"SW91.Nonexistent.ProgId", L"", L"clsid" };
        int pi = (int)(c % 8), ci = (int)(d % 6);
        CLSID g1, g2;
        LPOLESTR pid = NULL;
        char t1[48], t2[48], pn[64];
        memset(&g1, 0xAB, sizeof(g1));
        memset(&g2, 0xAB, sizeof(g2));
        HRESULT h1 = p_CLSIDFromProgID(kP[pi], &g1);
        HRESULT h2 = p_CLSIDFromProgIDEx ? p_CLSIDFromProgIDEx(kP[pi], &g2) : E_NOTIMPL;
        HRESULT h3 = p_ProgIDFromCLSID(&kM5Clsid[ci], &pid);
        w2a(pid, 60, pn, sizeof(pn));
        if (pid) p_CoTaskMemFree(pid);
        m5_guid(&g1, t1, sizeof(t1));
        m5_guid(&g2, t2, sizeof(t2));
        snprintf(v, vn, "progid:%d,%d:%08lX,%s:%08lX,%s:%08lX,%s", pi, ci, H(h1), t1, H(h2), t2, H(h3), SUCCEEDED(h3) ? pn : "-");
    } else if (op == 19) {
        static const int kCch[5] = { 0, 38, 39, 40, 1 };
        GUID g1, g2;
        WCHAR w[48];
        LPOLESTR sf = NULL;
        char t[48];
        int cch = kCch[c % 5];
        HRESULT h1 = p_CoCreateGuid(&g1), h2 = p_CoCreateGuid(&g2);
        wmemset(w, L'#', 48);
        int n = p_StringFromGUID2(&kM5Clsid[d % 6], w, cch);
        HRESULT h3 = p_StringFromCLSID(&kM5Clsid[d % 6], &sf);
        w2a(sf, 40, t, sizeof(t));
        if (sf) p_CoTaskMemFree(sf);
        snprintf(v, vn, "guid:%08lX,%08lX,v%u%u,var%u%u,diff%d:s2g%d,%d,w%u:%08lX,%s", H(h1), H(h2), (unsigned)(g1.Data3 >> 12), (unsigned)(g2.Data3 >> 12),
                 (unsigned)(g1.Data4[0] >> 6), (unsigned)(g2.Data4[0] >> 6), memcmp(&g1, &g2, sizeof(g1)) != 0, cch, n, (unsigned)w[cch < 48 ? cch : 0], H(h3), t);
    } else {
        static const GUID *const kIid[4] = { &SW_IID_IUnknown, &SW_IID_IClassFactory, &SW_IID_IStream, &SW_IID_IStorage5 };
        void *obj = NULL;
        int st = (int)(c & 1);
        const GUID *iid = kIid[(c >> 1) % 4];
        if (!m) { snprintf(v, vn, "bind:empty"); return; }
        hr = st ? m->lpVtbl->BindToStorage(m, M5.bc, NULL, iid, &obj) : m->lpVtbl->BindToObject(m, M5.bc, NULL, iid, &obj);
        int who = !obj ? 0 : obj == (void *)&g_m5obj ? 1 : obj == (void *)&g_m5obj2 ? 2 : 3;
        com_rel(obj);
        m5_dn(m, NULL, s1, sizeof(s1));
        snprintf(v, vn, "bind:%d,s%d,i%d:%08lX,o%d:%s", k, st, (int)((c >> 1) % 4), H(hr), who, s1);
    }
}

static void fuzz_ole_moniker_bind(void)
{
    const uint64_t seed = 0x9105B1ADC0A00005ULL;
    HMODULE mo = LoadLibraryA("ole32.dll");
    int ok;
    char stage[48] = "noapi";
    LOAD(mo, OleInitialize); LOAD(mo, OleUninitialize); LOAD(mo, CreateItemMoniker); LOAD(mo, CreateFileMoniker); LOAD(mo, CreateGenericComposite);
    LOAD(mo, CreatePointerMoniker); LOAD(mo, CreateClassMoniker); LOAD(mo, CreateAntiMoniker); LOAD(mo, MkParseDisplayName); LOAD(mo, GetRunningObjectTable);
    LOAD(mo, CreateBindCtx); LOAD(mo, CreateStreamOnHGlobal); LOAD(mo, GetHGlobalFromStream); LOAD(mo, OleSaveToStream); LOAD(mo, OleLoadFromStream);
    LOAD(mo, StringFromCLSID); LOAD(mo, CLSIDFromString); LOAD(mo, IIDFromString); LOAD(mo, StringFromGUID2); LOAD(mo, ProgIDFromCLSID);
    LOAD(mo, CLSIDFromProgID); LOAD(mo, CLSIDFromProgIDEx); LOAD(mo, CoCreateGuid); LOAD(mo, CoTaskMemFree);
    ok = p_OleInitialize && p_OleUninitialize && p_CreateItemMoniker && p_CreateFileMoniker && p_CreateGenericComposite && p_CreatePointerMoniker &&
         p_CreateClassMoniker && p_CreateAntiMoniker && p_MkParseDisplayName && p_GetRunningObjectTable && p_CreateBindCtx && p_CreateStreamOnHGlobal &&
         p_GetHGlobalFromStream && p_OleSaveToStream && p_OleLoadFromStream && p_StringFromCLSID && p_CLSIDFromString && p_IIDFromString &&
         p_StringFromGUID2 && p_ProgIDFromCLSID && p_CLSIDFromProgID && p_CoCreateGuid && p_CoTaskMemFree;
    memset(&M5, 0, sizeof(M5));
    HRESULT hi = ok ? p_OleInitialize(NULL) : E_FAIL;
    if (ok) {
        HRESULT h1 = p_GetRunningObjectTable(0, &M5.rot), h2 = p_CreateBindCtx(0, &M5.bc);
        p_CreateItemMoniker(L"!", L"sw91item", &M5.m[0]);
        p_CreateFileMoniker(L"C:\\sw91nx\\a\\b.txt", &M5.m[1]);
        p_CreateClassMoniker(&kM5Clsid[0], &M5.m[2]);
        p_CreateAntiMoniker(&M5.m[3]);
        if (FAILED(hi) || FAILED(h1) || FAILED(h2) || !M5.rot || !M5.bc || !M5.m[0] || !M5.m[1] || !M5.m[2] || !M5.m[3]) {
            ok = 0;
            snprintf(stage, sizeof(stage), "nocom:%08lX,%08lX,%08lX", H(hi), H(h1), H(h2));
        }
    }
    run_domain("ole_moniker_bind", seed, 21, ok, stage, m5_step);
    if (M5.rot) for (int i = 0; i < M5_REGS; i++) if (M5.reg[i]) M5.rot->lpVtbl->Revoke(M5.rot, M5.reg[i]);
    for (int i = 0; i < M5_SLOTS; i++) com_clear((void **)&M5.m[i]);
    com_clear((void **)&M5.clone);
    com_clear((void **)&M5.stm);
    if (M5.bc) { M5.bc->lpVtbl->ReleaseBoundObjects(M5.bc); com_clear((void **)&M5.bc); }
    com_clear((void **)&M5.rot);
    if (SUCCEEDED(hi)) p_OleUninitialize();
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
    norm_init();
    printf("# sweep91_oracle: 5 stateful Win11-WINEISM/NT-Security-Token/GDI-DC-Clip-Transform/User32-WindowPos-ZOrder/"
           "OLE-Moniker-ROT fuzzers x 200 steps = 1000 transitions\n");
    fuzz_win11_wineism_probes();
    fuzz_nt_sec_tok();
    fuzz_gdi_dc_clip_xform();
    fuzz_u32_winpos_zorder();
    fuzz_ole_moniker_bind();
    fflush(stdout);
    return 0;
}
