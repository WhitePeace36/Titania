/*
 * sweep75_oracle.c - Sweep Pack 75: ComCtl32-Controls/Ole32-Moniker-ROT/BCrypt-KDF-HMAC/NtDll-Section-VM/
 *                    GDI-Brush-Pen-Clip Fuzzer #41
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.cc_ctrl2     (200 steps): comctl32 tab (insert/count/cursel/get/delete/delete-all), header (insert/get/
 *                                     set/delete against a width model), trackbar (range/pos/page/line size),
 *                                     progress (range32/pos/delta/step), up-down (range32/pos32) and status bar
 *                                     (parts/text) controls on a hidden parent; no pixel sizes are logged
 *   2. fuzz.ole_moniker  (200 steps): ole32 file/item/composite/pointer/class monikers in six slots, GetDisplayName/
 *                                     ComposeWith/IsEqual/Hash/CommonPrefixWith/RelativePathTo/Inverse/Reduce/
 *                                     IsSystemMoniker, IPersistStream::Save into an HGLOBAL stream, a per-process
 *                                     ROT name (Register/IsRunning/GetObject/Revoke), CLSID/IID/ProgID string helpers
 *   3. fuzz.bcrypt_kdf   (200 steps): bcrypt (HMAC) hash slots (create/data/finish/duplicate/properties/destroy),
 *                                     PBKDF2, HKDF, AES-128/192/256 CBC/ECB/GCM key slots with fixed IV/nonce/AAD/tag,
 *                                     BCRYPT_KEY_DATA_BLOB export/import (also corrupted blobs), bad lengths and tags
 *   4. fuzz.nt_vm_sec    (200 steps): ntdll NtAllocate/Protect/Query/Free/ReadVirtualMemory on private regions
 *                                     (guard, no-access, MEM_RESET, bad sizes/alignments), pagefile sections
 *                                     (create/query/extend/map/unmap/close, two-view coherence)
 *   5. fuzz.gdi_draw     (200 steps): gdi32 memory DC on a 32x32 32bpp DIB section: brushes, pens, select/delete,
 *                                     pixels, FillRect/Rectangle/Ellipse/Polygon/LineTo/PatBlt/BitBlt, clipping;
 *                                     every drawing step logs an FNV-1a hash of the pixel buffer
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, base addresses, PIDs, pointer-moniker hashes, BCrypt object lengths or
 * timestamps.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <objidl.h>
#include <bcrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357373553574545ULL;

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

#define H(x) ((unsigned long)(x))

static WCHAR *wc(const WCHAR *s) { return (WCHAR *)(ULONG_PTR)s; }

/* =========================================================================
 * DOMAIN 1: comctl32 tab/header/trackbar/progress/up-down/status controls (200 steps)
 * ========================================================================= */
static HWND (WINAPI *p_CreateWindowExW)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU,
                                        HINSTANCE, void *);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_InitCommonControlsEx)(const INITCOMMONCONTROLSEX *);

enum { CT_TAB, CT_HDR, CT_TRK, CT_PRG, CT_UPD, CT_SB, CT_N };
static const WCHAR *const kCtlCls[CT_N] = { L"SysTabControl32", L"SysHeader32", L"msctls_trackbar32",
                                            L"msctls_progress32", L"msctls_updown32", L"msctls_statusbar32" };
static const WCHAR *const kCtTxt[8] = { L"Alpha", L"", L"Tab 3", L"x", L"Longer caption text", L"\x00e4\x00f6\x00fc",
                                        L"a&b", L"12345" };
static const int kSbEdges[6] = { 20, 60, 110, -1, 5, 300 };

static struct {
    HWND parent, c[CT_N];
    int hw[32], hn; /* header width model */
} S1;

static LRESULT snd(int ct, UINT m, WPARAM w, LPARAM l) { return p_SendMessageW(S1.c[ct], m, w, l); }

static void cc_create(int ct)
{
    if (S1.c[ct]) p_DestroyWindow(S1.c[ct]);
    S1.c[ct] = p_CreateWindowExW(0, kCtlCls[ct], L"", WS_CHILD, 0, 0, 200, 30, S1.parent, (HMENU)(ULONG_PTR)(100 + ct),
                                 GetModuleHandleW(NULL), NULL);
    if (ct == CT_HDR) S1.hn = 0;
}

static void hdr_model_ins(int i, int w)
{
    if (i < 0 || S1.hn >= 32) return;
    if (i > S1.hn) i = S1.hn;
    memmove(&S1.hw[i + 1], &S1.hw[i], (size_t)(S1.hn - i) * sizeof(int));
    S1.hw[i] = w;
    S1.hn++;
}

static void cc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR buf[72];
    if (op <= 1) {
        TCITEMW ti;
        memset(&ti, 0, sizeof(ti));
        ti.mask = TCIF_TEXT | TCIF_PARAM;
        ti.pszText = wc(kCtTxt[b % 8]);
        ti.lParam = (LPARAM)(b & 0xFF);
        LRESULT r = snd(CT_TAB, TCM_INSERTITEMW, a % 6, (LPARAM)&ti);
        snprintf(v, vn, "tins:%u:%u:%ld:%ld", a % 6, b % 8, (long)r, (long)snd(CT_TAB, TCM_GETITEMCOUNT, 0, 0));
    } else if (op == 2) {
        int sel = (int)(a % 7) - 1;
        LRESULT prev = snd(CT_TAB, TCM_SETCURSEL, (WPARAM)sel, 0);
        snprintf(v, vn, "tsel:%d:%ld:%ld", sel, (long)prev, (long)snd(CT_TAB, TCM_GETCURSEL, 0, 0));
    } else if (op == 3) {
        static const int kCch[4] = { 64, 3, 1, 0 };
        TCITEMW ti;
        memset(&ti, 0, sizeof(ti));
        memset(buf, 0, sizeof(buf));
        ti.mask = TCIF_TEXT | TCIF_PARAM;
        ti.pszText = buf;
        ti.cchTextMax = kCch[b % 4];
        ti.lParam = 0x7777;
        LRESULT r = snd(CT_TAB, TCM_GETITEMW, a % 7, (LPARAM)&ti);
        uint32_t h = ti.pszText ? fnv(ti.pszText, wcsnlen(ti.pszText, 64) * sizeof(WCHAR)) : 0;
        snprintf(v, vn, "tget:%u:%d:%ld:%08X:%ld", a % 7, kCch[b % 4], (long)r, h, (long)ti.lParam);
    } else if (op == 4) {
        LRESULT r = b % 5 == 0 ? snd(CT_TAB, TCM_DELETEALLITEMS, 0, 0) : snd(CT_TAB, TCM_DELETEITEM, a % 7, 0);
        snprintf(v, vn, "tdel:%d:%ld:%ld:%ld", b % 5 == 0 ? -1 : (int)(a % 7), (long)r,
                 (long)snd(CT_TAB, TCM_GETITEMCOUNT, 0, 0), (long)snd(CT_TAB, TCM_GETCURSEL, 0, 0));
    } else if (op <= 6) {
        static const int kFmt[3] = { HDF_LEFT, HDF_RIGHT, HDF_CENTER };
        HDITEMW hi;
        memset(&hi, 0, sizeof(hi));
        hi.mask = HDI_TEXT | HDI_WIDTH | HDI_FORMAT | HDI_LPARAM;
        hi.pszText = wc(kCtTxt[b % 8]);
        hi.cxy = (int)(c % 20) * 10;
        hi.fmt = kFmt[d % 3] | HDF_STRING;
        hi.lParam = (LPARAM)(c & 0xFF);
        LRESULT r = snd(CT_HDR, HDM_INSERTITEMW, a % 6, (LPARAM)&hi);
        if (r >= 0) hdr_model_ins((int)r, hi.cxy);
        snprintf(v, vn, "hins:%u:%u:%u:%ld:%ld", a % 6, b % 8, d % 3, (long)r, (long)snd(CT_HDR, HDM_GETITEMCOUNT, 0, 0));
    } else if (op == 7) {
        static const int kCch[3] = { 64, 4, 1 };
        HDITEMW hi;
        uint32_t i = a % 7;
        memset(&hi, 0, sizeof(hi));
        memset(buf, 0, sizeof(buf));
        hi.mask = HDI_TEXT | HDI_WIDTH | HDI_FORMAT | HDI_LPARAM;
        hi.pszText = buf;
        hi.cchTextMax = kCch[b % 3];
        hi.cxy = -12345;
        LRESULT r = snd(CT_HDR, HDM_GETITEMW, i, (LPARAM)&hi);
        int wm = (int)i < S1.hn ? hi.cxy == S1.hw[i] : -1;
        uint32_t h = hi.pszText ? fnv(hi.pszText, wcsnlen(hi.pszText, 64) * sizeof(WCHAR)) : 0;
        snprintf(v, vn, "hget:%u:%d:%ld:%08X:%X:%d:%ld", i, kCch[b % 3], (long)r, h, (unsigned)hi.fmt, wm, (long)hi.lParam);
    } else if (op == 8) {
        HDITEMW hi;
        uint32_t i = a % 7;
        memset(&hi, 0, sizeof(hi));
        hi.mask = (b & 1 ? HDI_TEXT : 0) | (b & 2 ? HDI_WIDTH : 0);
        hi.pszText = wc(kCtTxt[c % 8]);
        hi.cxy = (int)(d % 25) * 8;
        LRESULT r = snd(CT_HDR, HDM_SETITEMW, i, (LPARAM)&hi);
        if (r && (b & 2) && (int)i < S1.hn) S1.hw[i] = hi.cxy;
        snprintf(v, vn, "hset:%u:%u:%u:%ld", i, b & 3, c % 8, (long)r);
    } else if (op == 9) {
        uint32_t i = a % 7;
        LRESULT r = snd(CT_HDR, HDM_DELETEITEM, i, 0);
        if (r && (int)i < S1.hn) { memmove(&S1.hw[i], &S1.hw[i + 1], (size_t)(S1.hn - (int)i - 1) * sizeof(int)); S1.hn--; }
        snprintf(v, vn, "hdel:%u:%ld:%ld", i, (long)r, (long)snd(CT_HDR, HDM_GETITEMCOUNT, 0, 0));
    } else if (op == 10) {
        uint32_t sub = b % 4;
        LRESULT r = 0;
        if (sub == 0) r = snd(CT_TRK, TBM_SETRANGE, TRUE, MAKELONG(c % 50, d % 120));
        else if (sub == 1) r = snd(CT_TRK, TBM_SETPOS, TRUE, (LPARAM)((int)(c % 160) - 10));
        else if (sub == 2) r = snd(CT_TRK, TBM_SETPAGESIZE, 0, (LPARAM)(c % 30));
        else r = snd(CT_TRK, TBM_SETLINESIZE, 0, (LPARAM)(c % 9));
        snprintf(v, vn, "trk:%u:%u:%u:%ld:%ld:%ld:%ld", sub, c % 160, d % 120, (long)r, (long)snd(CT_TRK, TBM_GETPOS, 0, 0),
                 (long)snd(CT_TRK, TBM_GETRANGEMIN, 0, 0), (long)snd(CT_TRK, TBM_GETRANGEMAX, 0, 0));
    } else if (op == 11) {
        uint32_t sub = b % 5;
        int x = (int)(c % 300) - 50, y = (int)(d % 400) - 20;
        LRESULT r = 0, r2 = -99;
        if (sub == 0) r = snd(CT_PRG, PBM_SETRANGE32, (WPARAM)x, (LPARAM)y);
        else if (sub == 1) r = snd(CT_PRG, PBM_SETPOS, (WPARAM)x, 0);
        else if (sub == 2) r = snd(CT_PRG, PBM_DELTAPOS, (WPARAM)(x / 3), 0);
        else if (sub == 3) { r = snd(CT_PRG, PBM_SETSTEP, (WPARAM)(x / 4), 0); r2 = snd(CT_PRG, PBM_STEPIT, 0, 0); }
        else r = snd(CT_PRG, PBM_STEPIT, 0, 0);
        snprintf(v, vn, "prg:%u:%d:%d:%ld:%ld:%ld", sub, x, y, (long)r, (long)r2, (long)snd(CT_PRG, PBM_GETPOS, 0, 0));
    } else if (op == 12) {
        uint32_t sub = b % 3;
        int x = (int)(c % 200) - 60, y = (int)(d % 200) - 40;
        LRESULT r = 0;
        BOOL err = 7;
        int lo = -777, hi = -777;
        if (sub == 0) r = snd(CT_UPD, UDM_SETRANGE32, (WPARAM)x, (LPARAM)y);
        else if (sub == 1) r = snd(CT_UPD, UDM_SETPOS32, 0, (LPARAM)x);
        LRESULT pos = snd(CT_UPD, UDM_GETPOS32, 0, (LPARAM)&err);
        snd(CT_UPD, UDM_GETRANGE32, (WPARAM)&lo, (LPARAM)&hi);
        snprintf(v, vn, "upd:%u:%d:%d:%ld:%ld:%d:%d:%d", sub, x, y, (long)r, (long)pos, err != 0, lo, hi);
    } else if (op == 13) {
        int e[8], n = b % 9 == 0 ? 300 : (int)(a % 6);
        for (int i = 0; i < 8; i++) e[i] = kSbEdges[(c + (uint32_t)i * (d % 5 + 1)) % 6];
        LRESULT r = snd(CT_SB, SB_SETPARTS, (WPARAM)n, n <= 8 ? (LPARAM)e : 0);
        snprintf(v, vn, "sbparts:%d:%u:%ld:%ld", n, c % 6, (long)r, (long)snd(CT_SB, SB_GETPARTS, 0, 0));
    } else if (op == 14) {
        static const UINT kTy[3] = { 0, SBT_NOBORDERS, SBT_POPOUT };
        uint32_t part = a % 6;
        LRESULT r = snd(CT_SB, SB_SETTEXTW, part | kTy[b % 3], (LPARAM)kCtTxt[c % 8]);
        LRESULT len = snd(CT_SB, SB_GETTEXTLENGTHW, part, 0);
        memset(buf, 0, sizeof(buf));
        LRESULT g = (LOWORD(len) < 64) ? snd(CT_SB, SB_GETTEXTW, part, (LPARAM)buf) : -1;
        snprintf(v, vn, "sbtext:%u:%u:%u:%ld:%lX:%lX:%08X", part, b % 3, c % 8, (long)r, H(len), H(g),
                 fnv(buf, wcsnlen(buf, 64) * sizeof(WCHAR)));
    } else {
        int ct = (int)(a % CT_N);
        cc_create(ct);
        snprintf(v, vn, "recreate:%d:%d", ct, S1.c[ct] != NULL);
    }
}

static void fuzz_cc_ctrl2(void)
{
    const uint64_t seed = 0x4343435452324C35ULL;
    HMODULE u = LoadLibraryA("user32.dll"), m = LoadLibraryA("comctl32.dll");
    LOAD(u, CreateWindowExW); LOAD(u, DestroyWindow); LOAD(u, SendMessageW); LOAD(m, InitCommonControlsEx);
    int ok = p_CreateWindowExW && p_DestroyWindow && p_SendMessageW && p_InitCommonControlsEx;
    memset(&S1, 0, sizeof(S1));
    if (ok) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES |
                                                  ICC_PROGRESS_CLASS | ICC_UPDOWN_CLASS };
        p_InitCommonControlsEx(&icc);
        S1.parent = p_CreateWindowExW(0, L"STATIC", L"sw75", WS_POPUP, 0, 0, 320, 240, NULL, NULL,
                                      GetModuleHandleW(NULL), NULL);
        for (int i = 0; i < CT_N && S1.parent; i++) cc_create(i);
        for (int i = 0; i < CT_N; i++) ok = ok && S1.c[i];
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.cc_ctrl2.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        cc_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (p_DestroyWindow) {
        for (int i = 0; i < CT_N; i++) if (S1.c[i]) p_DestroyWindow(S1.c[i]);
        if (S1.parent) p_DestroyWindow(S1.parent);
    }
}

/* =========================================================================
 * DOMAIN 2: ole32 monikers, ROT and CLSID/ProgID helpers (200 steps)
 * ========================================================================= */
static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static void (WINAPI *p_CoTaskMemFree)(void *);
static HRESULT (WINAPI *p_CreateBindCtx)(DWORD, IBindCtx **);
static HRESULT (WINAPI *p_CreateFileMoniker)(const WCHAR *, IMoniker **);
static HRESULT (WINAPI *p_CreateItemMoniker)(const WCHAR *, const WCHAR *, IMoniker **);
static HRESULT (WINAPI *p_CreateGenericComposite)(IMoniker *, IMoniker *, IMoniker **);
static HRESULT (WINAPI *p_CreatePointerMoniker)(IUnknown *, IMoniker **);
static HRESULT (WINAPI *p_CreateClassMoniker)(const GUID *, IMoniker **);
static HRESULT (WINAPI *p_GetRunningObjectTable)(DWORD, IRunningObjectTable **);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
static HRESULT (WINAPI *p_GetHGlobalFromStream)(IStream *, HGLOBAL *);
static HRESULT (WINAPI *p_CLSIDFromString)(const WCHAR *, GUID *);
static HRESULT (WINAPI *p_StringFromCLSID)(const GUID *, WCHAR **);
static HRESULT (WINAPI *p_IIDFromString)(const WCHAR *, GUID *);
static int (WINAPI *p_StringFromGUID2)(const GUID *, WCHAR *, int);
static HRESULT (WINAPI *p_ProgIDFromCLSID)(const GUID *, WCHAR **);
static HRESULT (WINAPI *p_CLSIDFromProgID)(const WCHAR *, GUID *);

#define MK_N 6
static const WCHAR *const kMkFile[9] = { L"C:\\sw75\\dir\\file.txt", L"C:\\sw75\\dir", L"C:\\sw75\\other\\x.doc",
                                         L"..\\rel\\a.txt", L"sub\\b", L"\\\\server\\share\\f", L"C:\\", L"",
                                         L"C:\\sw75\\dir\\..\\file.txt" };
static const WCHAR *const kMkDelim[4] = { L"!", L"\\", L"/", L"" };
static const WCHAR *const kMkItem[5] = { L"item1", L"Sheet1", L"R1C1:R2C2", L"", L"a!b" };
static const GUID kMkGuid[4] = {
    { 0x00021401u, 0x0000u, 0x0000u, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } },              /* ShellLink */
    { 0x0D43FE01u, 0xF093u, 0x11CFu, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } }, /* FileSystemObject */
    { 0x13709620u, 0xC279u, 0x11CEu, { 0xA4, 0x9E, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } }, /* Shell.Application */
    { 0x5357A075u, 0x0BADu, 0x4000u, { 0x80, 1, 2, 3, 4, 5, 6, 7 } } };                 /* unregistered */
static const WCHAR *const kGuidStr[12] = {
    L"{00021401-0000-0000-C000-000000000046}", L"{0d43fe01-f093-11cf-8940-00a0c9054228}",
    L"00021401-0000-0000-C000-000000000046", L"{00021401-0000-0000-C000-00000000004}", L"{00021401-0000-0000-C000-0000000000460}",
    L"{00021401-0000-0000-G000-000000000046}", L"", L"{}", L"Scripting.FileSystemObject", L"Shell.Application",
    L"No.Such.ProgId.SW75", L"{00021401 0000-0000-C000-000000000046}" };
static const WCHAR *const kProgId[6] = { L"Scripting.FileSystemObject", L"Shell.Application", L"lnkfile",
                                         L"No.Such.ProgId.SW75", L"", L"scripting.filesystemobject" };

static struct {
    IBindCtx *bc;
    IMoniker *m[MK_N];
    int ptr[MK_N];          /* slot contains a pointer moniker (Hash derives from an address) */
    IRunningObjectTable *rot;
    IMoniker *rotname;
    DWORD cookie[2];
} S2;

static void mk_set(uint32_t i, IMoniker *mk, int ptr)
{
    if (S2.m[i]) IMoniker_Release(S2.m[i]);
    S2.m[i] = mk;
    S2.ptr[i] = mk ? ptr : 0;
}

/* "<mksys>:<dn hr>:<len>:<hash>" of a moniker, or "null". */
static void mk_desc(IMoniker *mk, char *o, size_t on)
{
    if (!mk) { snprintf(o, on, "null"); return; }
    DWORD sys = 0xFFFF;
    HRESULT hs = IMoniker_IsSystemMoniker(mk, &sys);
    WCHAR *dn = NULL;
    HRESULT hd = IMoniker_GetDisplayName(mk, S2.bc, NULL, &dn);
    snprintf(o, on, "%lX/%lu:%08lX:%u:%08X", H(hs), H(sys), H(hd), dn ? (unsigned)wcslen(dn) : 0u, wfnv(dn));
    if (dn) p_CoTaskMemFree(dn);
}

static void mk_store_result(uint32_t z, IMoniker *out, int ptr, char *d, size_t dn)
{
    mk_desc(out, d, dn);
    if (out) mk_set(z, out, ptr);
}

static void ole_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char ds[64];
    uint32_t x = a % MK_N, y = b % MK_N, z = c % MK_N;
    IMoniker *mk = NULL;
    HRESULT hr;
    if (op == 0) {
        hr = p_CreateFileMoniker(kMkFile[b % 9], &mk);
        mk_store_result(x, mk, 0, ds, sizeof(ds));
        snprintf(v, vn, "file:%u:%u:%08lX:%s", x, b % 9, H(hr), ds);
    } else if (op == 1) {
        hr = p_CreateItemMoniker(kMkDelim[b % 4], kMkItem[c % 5], &mk);
        mk_store_result(x, mk, 0, ds, sizeof(ds));
        snprintf(v, vn, "item:%u:%u:%u:%08lX:%s", x, b % 4, c % 5, H(hr), ds);
    } else if (op == 2) {
        IMoniker *l = d % 7 == 0 ? NULL : S2.m[y], *r = d % 11 == 0 ? NULL : S2.m[z];
        hr = p_CreateGenericComposite(l, r, &mk);
        mk_store_result(x, mk, (l && S2.ptr[y]) || (r && S2.ptr[z]), ds, sizeof(ds));
        snprintf(v, vn, "comp:%u:%d:%d:%08lX:%s", x, l ? (int)y : -1, r ? (int)z : -1, H(hr), ds);
    } else if (op == 3) {
        IUnknown *pu = S2.m[y] ? (IUnknown *)S2.m[y] : NULL;
        hr = p_CreatePointerMoniker(pu, &mk);
        mk_store_result(x, mk, 1, ds, sizeof(ds));
        snprintf(v, vn, "ptr:%u:%d:%08lX:%s", x, pu ? (int)y : -1, H(hr), ds);
    } else if (op == 4) {
        hr = p_CreateClassMoniker(&kMkGuid[b % 4], &mk);
        mk_store_result(x, mk, 0, ds, sizeof(ds));
        snprintf(v, vn, "class:%u:%u:%08lX:%s", x, b % 4, H(hr), ds);
    } else if (op == 5) {
        mk_desc(S2.m[x], ds, sizeof(ds));
        snprintf(v, vn, "desc:%u:%s", x, ds);
    } else if (op == 6) {
        if (!S2.m[x] || !S2.m[y]) { snprintf(v, vn, "compose:%u:%u:empty", x, y); return; }
        hr = IMoniker_ComposeWith(S2.m[x], S2.m[y], d & 1, &mk);
        mk_store_result(z, mk, S2.ptr[x] || S2.ptr[y], ds, sizeof(ds));
        snprintf(v, vn, "compose:%u:%u:%u:%u:%08lX:%s", x, y, z, d & 1, H(hr), ds);
    } else if (op == 7) {
        if (!S2.m[x]) { snprintf(v, vn, "eqhash:%u:empty", x); return; }
        HRESULT he = S2.m[y] ? IMoniker_IsEqual(S2.m[x], S2.m[y]) : IMoniker_IsEqual(S2.m[x], NULL);
        DWORD hv = 0;
        HRESULT hh = IMoniker_Hash(S2.m[x], &hv);
        if (S2.ptr[x]) snprintf(v, vn, "eqhash:%u:%d:%08lX:%08lX:ptr", x, S2.m[y] ? (int)y : -1, H(he), H(hh));
        else snprintf(v, vn, "eqhash:%u:%d:%08lX:%08lX:%08lX", x, S2.m[y] ? (int)y : -1, H(he), H(hh), H(hv));
    } else if (op == 8) {
        if (!S2.m[x] || !S2.m[y]) { snprintf(v, vn, "prefix:%u:%u:empty", x, y); return; }
        int rel = d & 1;
        hr = rel ? IMoniker_RelativePathTo(S2.m[x], S2.m[y], &mk) : IMoniker_CommonPrefixWith(S2.m[x], S2.m[y], &mk);
        mk_store_result(z, mk, S2.ptr[x] || S2.ptr[y], ds, sizeof(ds));
        snprintf(v, vn, "%s:%u:%u:%u:%08lX:%s", rel ? "relpath" : "prefix", x, y, z, H(hr), ds);
    } else if (op == 9) {
        if (!S2.m[x]) { snprintf(v, vn, "invred:%u:empty", x); return; }
        int red = d & 1;
        IMoniker *left = NULL;
        hr = red ? IMoniker_Reduce(S2.m[x], S2.bc, MKRREDUCE_ALL, &left, &mk) : IMoniker_Inverse(S2.m[x], &mk);
        if (left) IMoniker_Release(left);
        mk_store_result(z, mk, S2.ptr[x], ds, sizeof(ds));
        snprintf(v, vn, "%s:%u:%u:%08lX:%s", red ? "reduce" : "inverse", x, z, H(hr), ds);
    } else if (op == 10) {
        char *p = v;
        size_t left = vn;
        int n = snprintf(p, left, "sys");
        for (int i = 0; i < MK_N && n > 0 && (size_t)n < left; i++) {
            p += n; left -= (size_t)n;
            DWORD sys = 0xFFFF;
            HRESULT hs = S2.m[i] ? IMoniker_IsSystemMoniker(S2.m[i], &sys) : -1;
            n = S2.m[i] ? snprintf(p, left, ":%lX/%lu", H(hs), H(sys)) : snprintf(p, left, ":-");
        }
    } else if (op == 11) {
        GUID g;
        WCHAR *s = NULL, gb[72];
        static const int kCch[4] = { 39, 38, 0, 64 };
        memset(&g, 0xA5, sizeof(g));
        int iid = d & 1;
        hr = iid ? p_IIDFromString(kGuidStr[b % 12], &g) : p_CLSIDFromString(kGuidStr[b % 12], &g);
        HRESULT h2 = p_StringFromCLSID(&g, &s);
        memset(gb, 0, sizeof(gb));
        int r = p_StringFromGUID2(&g, gb, kCch[c % 4]);
        snprintf(v, vn, "%s:%u:%08lX:%08X:%08lX:%08X:%d:%d:%08X", iid ? "iid" : "clsid", b % 12, H(hr), fnv(&g, sizeof(g)),
                 H(h2), wfnv(s), kCch[c % 4], r, fnv(gb, sizeof(gb)));
        if (s) p_CoTaskMemFree(s);
    } else if (op == 12) {
        GUID g;
        WCHAR *s = NULL;
        memset(&g, 0, sizeof(g));
        if (d & 1) {
            hr = p_CLSIDFromProgID(kProgId[b % 6], &g);
            snprintf(v, vn, "fromprogid:%u:%08lX:%08X", b % 6, H(hr), hr == S_OK ? fnv(&g, sizeof(g)) : 0u);
        } else {
            hr = p_ProgIDFromCLSID(&kMkGuid[b % 4], &s);
            snprintf(v, vn, "toprogid:%u:%08lX:%08X", b % 4, H(hr), wfnv(s));
            if (s) p_CoTaskMemFree(s);
        }
    } else if (op == 13) {
        if (!S2.m[x]) { snprintf(v, vn, "save:%u:empty", x); return; }
        if (S2.ptr[x]) { snprintf(v, vn, "save:%u:ptr", x); return; }
        IStream *st = NULL;
        HRESULT hc = p_CreateStreamOnHGlobal(NULL, TRUE, &st);
        if (hc != S_OK || !st) { snprintf(v, vn, "save:%u:stm:%08lX", x, H(hc)); return; }
        hr = IMoniker_Save(S2.m[x], st, d & 1);
        STATSTG ss;
        memset(&ss, 0, sizeof(ss));
        HRESULT hs = IStream_Stat(st, &ss, STATFLAG_NONAME);
        HGLOBAL hg = NULL;
        uint32_t h = 0;
        if (hs == S_OK && p_GetHGlobalFromStream(st, &hg) == S_OK && hg && ss.cbSize.QuadPart <= GlobalSize(hg)) {
            void *pm = GlobalLock(hg);
            if (pm) { h = fnv(pm, (size_t)ss.cbSize.QuadPart); GlobalUnlock(hg); }
        }
        IStream_Release(st);
        snprintf(v, vn, "save:%u:%u:%08lX:%08lX:%lu:%08X", x, d & 1, H(hr), H(hs), H(ss.cbSize.LowPart), h);
    } else {
        uint32_t sub = b % 5, ck = c % 2;
        if (!S2.rot || !S2.rotname) { snprintf(v, vn, "rot:%u:none", sub); return; }
        if (sub == 0) {
            if (!S2.m[x] || S2.ptr[x]) { snprintf(v, vn, "rot:reg:%u:noobj", x); return; }
            DWORD ckv = 0;
            hr = IRunningObjectTable_Register(S2.rot, 0, (IUnknown *)S2.m[x], S2.rotname, &ckv);
            int had = S2.cookie[ck] != 0;
            if (SUCCEEDED(hr) && ckv) {
                if (S2.cookie[ck]) IRunningObjectTable_Revoke(S2.rot, S2.cookie[ck]);
                S2.cookie[ck] = ckv;
            }
            snprintf(v, vn, "rot:reg:%u:%u:%d:%08lX:%d", x, ck, had, H(hr), ckv != 0);
        } else if (sub == 1 || sub == 4) {
            IMoniker *q = sub == 1 ? S2.rotname : S2.m[x];
            hr = q ? IRunningObjectTable_IsRunning(S2.rot, q) : E_POINTER;
            snprintf(v, vn, "rot:isrun:%d:%08lX", sub == 1 ? -1 : (int)x, H(hr));
        } else if (sub == 2) {
            IUnknown *pu = NULL;
            hr = IRunningObjectTable_GetObject(S2.rot, S2.rotname, &pu);
            if (pu) IUnknown_Release(pu);
            snprintf(v, vn, "rot:get:%08lX:%d", H(hr), pu != NULL);
        } else {
            DWORD ckv = d % 5 == 0 ? 0x5357u : S2.cookie[ck];
            hr = IRunningObjectTable_Revoke(S2.rot, ckv);
            if (ckv == S2.cookie[ck]) S2.cookie[ck] = 0;
            snprintf(v, vn, "rot:revoke:%u:%d:%08lX", ck, d % 5 == 0 ? -1 : ckv != 0, H(hr));
        }
    }
}

static void fuzz_ole_moniker(void)
{
    const uint64_t seed = 0x4F4C454D4F4E4B35ULL;
    HMODULE m = LoadLibraryA("ole32.dll");
    LOAD(m, CoInitializeEx); LOAD(m, CoUninitialize); LOAD(m, CoTaskMemFree); LOAD(m, CreateBindCtx);
    LOAD(m, CreateFileMoniker); LOAD(m, CreateItemMoniker); LOAD(m, CreateGenericComposite); LOAD(m, CreatePointerMoniker);
    LOAD(m, CreateClassMoniker); LOAD(m, GetRunningObjectTable); LOAD(m, CreateStreamOnHGlobal); LOAD(m, GetHGlobalFromStream);
    LOAD(m, CLSIDFromString); LOAD(m, StringFromCLSID); LOAD(m, IIDFromString); LOAD(m, StringFromGUID2);
    LOAD(m, ProgIDFromCLSID); LOAD(m, CLSIDFromProgID);
    int ok = p_CoInitializeEx && p_CoUninitialize && p_CoTaskMemFree && p_CreateBindCtx && p_CreateFileMoniker &&
             p_CreateItemMoniker && p_CreateGenericComposite && p_CreatePointerMoniker && p_CreateClassMoniker &&
             p_GetRunningObjectTable && p_CreateStreamOnHGlobal && p_GetHGlobalFromStream && p_CLSIDFromString &&
             p_StringFromCLSID && p_IIDFromString && p_StringFromGUID2 && p_ProgIDFromCLSID && p_CLSIDFromProgID;
    HRESULT hinit = E_FAIL;
    memset(&S2, 0, sizeof(S2));
    if (ok) {
        hinit = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        ok = p_CreateBindCtx(0, &S2.bc) == S_OK && S2.bc;
        /* Per-process ROT name (never logged) so parallel x86/x64 runs on one host cannot see each other. */
        WCHAR rn[64];
        _snwprintf(rn, 64, L"C:\\sw75rot\\%lu", (unsigned long)GetCurrentProcessId());
        rn[63] = 0;
        if (p_GetRunningObjectTable(0, &S2.rot) != S_OK) S2.rot = NULL;
        if (p_CreateFileMoniker(rn, &S2.rotname) != S_OK) S2.rotname = NULL;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.ole_moniker.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        ole_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S2.rot) {
        for (int i = 0; i < 2; i++) if (S2.cookie[i]) IRunningObjectTable_Revoke(S2.rot, S2.cookie[i]);
        IRunningObjectTable_Release(S2.rot);
    }
    if (S2.rotname) IMoniker_Release(S2.rotname);
    for (uint32_t i = 0; i < MK_N; i++) mk_set(i, NULL, 0);
    if (S2.bc) IBindCtx_Release(S2.bc);
    if (SUCCEEDED(hinit)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 3: bcrypt HMAC/PBKDF2/HKDF/AES key slots (200 steps)
 * ========================================================================= */
#ifndef BCRYPT_HKDF_ALGORITHM
#define BCRYPT_HKDF_ALGORITHM L"HKDF"
#endif
#ifndef BCRYPT_HKDF_HASH_ALGORITHM
#define BCRYPT_HKDF_HASH_ALGORITHM L"HkdfHashAlgorithm"
#endif
#ifndef BCRYPT_HKDF_SALT_AND_FINALIZE
#define BCRYPT_HKDF_SALT_AND_FINALIZE L"HkdfSaltAndFinalize"
#endif
#ifndef BCRYPT_HKDF_PRK_AND_FINALIZE
#define BCRYPT_HKDF_PRK_AND_FINALIZE L"HkdfPrkAndFinalize"
#endif
#define SW_KDF_HKDF_INFO 0x14

typedef LONG NTST;
static NTST (WINAPI *p_BCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE *, const WCHAR *, const WCHAR *, ULONG);
static NTST (WINAPI *p_BCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
static NTST (WINAPI *p_BCryptGetProperty)(BCRYPT_HANDLE, const WCHAR *, PUCHAR, ULONG, ULONG *, ULONG);
static NTST (WINAPI *p_BCryptSetProperty)(BCRYPT_HANDLE, const WCHAR *, PUCHAR, ULONG, ULONG);
static NTST (WINAPI *p_BCryptCreateHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static NTST (WINAPI *p_BCryptHashData)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
static NTST (WINAPI *p_BCryptFinishHash)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
static NTST (WINAPI *p_BCryptDuplicateHash)(BCRYPT_HASH_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, ULONG);
static NTST (WINAPI *p_BCryptDestroyHash)(BCRYPT_HASH_HANDLE);
static NTST (WINAPI *p_BCryptDeriveKeyPBKDF2)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG,
                                              ULONG);
static NTST (WINAPI *p_BCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG,
                                                   ULONG);
static NTST (WINAPI *p_BCryptKeyDerivation)(BCRYPT_KEY_HANDLE, BCryptBufferDesc *, PUCHAR, ULONG, ULONG *, ULONG);
static NTST (WINAPI *p_BCryptEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *,
                                      ULONG);
static NTST (WINAPI *p_BCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *,
                                      ULONG);
static NTST (WINAPI *p_BCryptExportKey)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, const WCHAR *, PUCHAR, ULONG, ULONG *, ULONG);
static NTST (WINAPI *p_BCryptImportKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, const WCHAR *, BCRYPT_KEY_HANDLE *, PUCHAR,
                                        ULONG, PUCHAR, ULONG, ULONG);
static NTST (WINAPI *p_BCryptDestroyKey)(BCRYPT_KEY_HANDLE);

static const WCHAR *const kHashAlg[5] = { L"SHA256", L"SHA384", L"SHA512", L"SHA1", L"MD5" };
static const ULONG kHashLen[5] = { 32, 48, 64, 20, 16 };
static const WCHAR *const kAesMode[3] = { L"ChainingModeCBC", L"ChainingModeECB", L"ChainingModeGCM" };

static struct {
    BCRYPT_ALG_HANDLE hmac[5], plain[5], aes[3], hkdf;
    BCRYPT_HASH_HANDLE h[3];
    int halg[3];            /* index into kHashAlg */
    BCRYPT_KEY_HANDLE k[3];
    int kmode[3];
} S3;

static void bc_key_free(uint32_t i)
{
    if (S3.k[i]) { p_BCryptDestroyKey(S3.k[i]); S3.k[i] = NULL; }
}

static void bc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    BYTE in[128], out[160], aux[160];
    ULONG cb = 0xEEEE, cb2 = 0xEEEE;
    NTST st, st2 = -1, st3 = -1;
    uint32_t s = a % 3, t = b % 3;
    fill_bytes(in, sizeof(in), d);
    memset(out, 0, sizeof(out));
    memset(aux, 0, sizeof(aux));
    if (op == 0) {
        static const WCHAR *const kName[8] = { L"SHA256", L"SHA1", L"MD5", L"AES", L"HKDF", L"BOGUS75", L"SHA512", L"RNG" };
        static const ULONG kFl[4] = { 0, BCRYPT_ALG_HANDLE_HMAC_FLAG, 0x1234, BCRYPT_HASH_REUSABLE_FLAG };
        BCRYPT_ALG_HANDLE h = NULL;
        ULONG hl = 0, bl = 0;
        st = p_BCryptOpenAlgorithmProvider(&h, kName[b % 8], NULL, kFl[c % 4]);
        if (st == 0 && h) {
            st2 = p_BCryptGetProperty(h, BCRYPT_HASH_LENGTH, (PUCHAR)&hl, sizeof(hl), &cb, 0);
            st3 = p_BCryptGetProperty(h, BCRYPT_BLOCK_LENGTH, (PUCHAR)&bl, sizeof(bl), &cb2, 0);
            NTST sc = p_BCryptCloseAlgorithmProvider(h, 0);
            snprintf(v, vn, "open:%u:%u:%08lX:%08lX:%lu:%08lX:%lu:%08lX", b % 8, c % 4, H(st), H(st2), H(hl), H(st3), H(bl),
                     H(sc));
        } else snprintf(v, vn, "open:%u:%u:%08lX", b % 8, c % 4, H(st));
    } else if (op == 1) {
        static const ULONG kSec[5] = { 0, 1, 16, 64, 120 };
        int hm = (b & 1) == 0;
        uint32_t ai = c % 5;
        ULONG fl = (d >> 8) & 1 ? BCRYPT_HASH_REUSABLE_FLAG : 0;
        ULONG sl = kSec[(d >> 4) % 5];
        if (S3.h[s]) { p_BCryptDestroyHash(S3.h[s]); S3.h[s] = NULL; }
        BCRYPT_ALG_HANDLE alg = hm ? S3.hmac[ai] : S3.plain[ai];
        st = p_BCryptCreateHash(alg, &S3.h[s], NULL, 0, sl ? in : NULL, sl, fl);
        if (st != 0) S3.h[s] = NULL;
        S3.halg[s] = (int)ai;
        snprintf(v, vn, "create:%u:%d:%u:%lu:%lX:%08lX", s, hm, ai, H(sl), H(fl), H(st));
    } else if (op == 2) {
        ULONG len = a % 9 == 0 ? 0 : b % 300;
        if (len > sizeof(in)) len = sizeof(in);
        st = p_BCryptHashData(S3.h[s], len ? in : NULL, len, 0);
        snprintf(v, vn, "data:%u:%d:%lu:%08lX", s, S3.h[s] != NULL, H(len), H(st));
    } else if (op == 3) {
        static const int kAdj[4] = { 0, -1, 1, 0 };
        ULONG want = (ULONG)((int)kHashLen[S3.halg[s]] + kAdj[b % 4]);
        st = p_BCryptFinishHash(S3.h[s], out, want, 0);
        snprintf(v, vn, "finish:%u:%d:%lu:%08lX:%08X", s, S3.h[s] != NULL, H(want), H(st), st == 0 ? fnv(out, want) : 0u);
    } else if (op == 4) {
        if (t == s) t = (s + 1) % 3;
        BCRYPT_HASH_HANDLE h2 = NULL;
        st = p_BCryptDuplicateHash(S3.h[s], &h2, NULL, 0, 0);
        if (st == 0 && h2) {
            if (S3.h[t]) p_BCryptDestroyHash(S3.h[t]);
            S3.h[t] = h2;
            S3.halg[t] = S3.halg[s];
        }
        snprintf(v, vn, "dup:%u:%u:%d:%08lX", s, t, S3.h[s] != NULL, H(st));
    } else if (op == 5) {
        ULONG hl = 0;
        WCHAR nm[32];
        memset(nm, 0, sizeof(nm));
        st = p_BCryptGetProperty(S3.h[s], BCRYPT_HASH_LENGTH, (PUCHAR)&hl, sizeof(hl), &cb, 0);
        st2 = p_BCryptGetProperty(S3.h[s], BCRYPT_ALGORITHM_NAME, (PUCHAR)nm, b & 1 ? 4 : sizeof(nm), &cb2, 0);
        snprintf(v, vn, "prop:%u:%d:%08lX:%lu:%08lX:%lu:%08X", s, S3.h[s] != NULL, H(st), H(hl), H(st2), H(cb2),
                 fnv(nm, sizeof(nm)));
    } else if (op == 6) {
        st = p_BCryptDestroyHash(S3.h[s]);
        int had = S3.h[s] != NULL;
        S3.h[s] = NULL;
        snprintf(v, vn, "destroy:%u:%d:%08lX", s, had, H(st));
    } else if (op == 7) {
        static const ULONGLONG kIt[5] = { 0, 1, 2, 10, 1000 };
        static const ULONG kOut[5] = { 0, 16, 32, 64, 100 };
        static const ULONG kPw[3] = { 0, 8, 32 };
        uint32_t ai = c % 5;
        int hm = b % 7 != 0;
        ULONG pl = kPw[(d >> 3) % 3], sl = (d >> 5) & 1 ? 16 : 0, ol = kOut[(d >> 6) % 5];
        ULONGLONG it = kIt[(d >> 9) % 5];
        st = p_BCryptDeriveKeyPBKDF2(hm ? S3.hmac[ai] : S3.plain[ai], pl ? in : NULL, pl, sl ? in + 64 : NULL, sl, it,
                                     ol ? out : NULL, ol, 0);
        snprintf(v, vn, "pbkdf2:%d:%u:%lu:%lu:%lu:%lu:%08lX:%08X", hm, ai, H(pl), H(sl), H(it), H(ol), H(st),
                 st == 0 ? fnv(out, ol) : 0u);
    } else if (op == 8) {
        static const WCHAR *const kHk[4] = { L"SHA256", L"SHA384", L"SHA1", L"BOGUS75" };
        static const ULONG kIkm[3] = { 16, 32, 0 };
        static const ULONG kOut[4] = { 16, 42, 0, 300 };
        if (!S3.hkdf) { snprintf(v, vn, "hkdf:noalg"); return; }
        uint32_t hi = b % 4, prk = (c & 1) && hi == 0;
        ULONG il = prk ? 32 : kIkm[(c >> 1) % 3], sl = (d >> 2) % 33, ol = kOut[(d >> 8) % 4];
        BCRYPT_KEY_HANDLE key = NULL;
        NTST st4 = -1;
        st = p_BCryptGenerateSymmetricKey(S3.hkdf, &key, NULL, 0, il ? in : NULL, il, 0);
        if (st == 0 && key) {
            st2 = p_BCryptSetProperty(key, BCRYPT_HKDF_HASH_ALGORITHM, (PUCHAR)wc(kHk[hi]),
                                      (ULONG)((wcslen(kHk[hi]) + 1) * sizeof(WCHAR)), 0);
            st3 = prk ? p_BCryptSetProperty(key, BCRYPT_HKDF_PRK_AND_FINALIZE, NULL, 0, 0)
                      : p_BCryptSetProperty(key, BCRYPT_HKDF_SALT_AND_FINALIZE, sl ? in + 80 : NULL, sl, 0);
            BCryptBuffer bf = { (ULONG)(c % 20), SW_KDF_HKDF_INFO, in + 40 };
            BCryptBufferDesc bd = { BCRYPTBUFFER_VERSION, 1, &bf };
            cb = 0;
            st4 = p_BCryptKeyDerivation(key, &bd, ol ? out : NULL, ol > sizeof(out) ? (ULONG)sizeof(out) : ol, &cb, 0);
            p_BCryptDestroyKey(key);
        }
        snprintf(v, vn, "hkdf:%u:%u:%lu:%lu:%lu:%08lX:%08lX:%08lX:%08lX:%lu:%08X", hi, prk, H(il), H(sl), H(ol), H(st), H(st2),
                 H(st3), H(st4), H(st4 == 0 ? cb : 0), st4 == 0 ? fnv(out, cb <= sizeof(out) ? cb : 0) : 0u);
    } else if (op == 9) {
        static const ULONG kKl[5] = { 16, 32, 24, 15, 0 };
        uint32_t mode = b % 3;
        ULONG kl = kKl[c % 5];
        BCRYPT_KEY_HANDLE nk = NULL;
        st = p_BCryptGenerateSymmetricKey(S3.aes[mode], &nk, NULL, 0, kl ? in : NULL, kl, 0);
        if (st == 0 && nk) { bc_key_free(s); S3.k[s] = nk; S3.kmode[s] = (int)mode; } /* failures keep the slot */
        snprintf(v, vn, "genkey:%u:%u:%lu:%08lX", s, mode, H(kl), H(st));
    } else if (op == 10) {
        static const ULONG kDl[6] = { 0, 16, 32, 17, 5, 48 };
        static const ULONG kIv[3] = { 16, 0, 8 };
        if (!S3.k[s] || S3.kmode[s] == 2) { snprintf(v, vn, "cipher:%u:nokey", s); return; }
        ULONG dl = kDl[b % 6], ivl = kIv[c % 3], fl = (d & 1) ? BCRYPT_BLOCK_PADDING : 0;
        BYTE iv[16], iv2[16];
        fill_bytes(iv, sizeof(iv), d ^ 0x55u);
        memcpy(iv2, iv, sizeof(iv));
        st = p_BCryptEncrypt(S3.k[s], dl ? in : NULL, dl, NULL, ivl ? iv : NULL, ivl, NULL, 0, &cb, fl);
        if (st == 0 && cb <= sizeof(out)) st2 = p_BCryptEncrypt(S3.k[s], dl ? in : NULL, dl, NULL, ivl ? iv : NULL, ivl, out,
                                                                cb, &cb, fl);
        int eq = -1;
        if (st2 == 0) {
            st3 = p_BCryptDecrypt(S3.k[s], out, cb, NULL, ivl ? iv2 : NULL, ivl, aux, sizeof(aux), &cb2, fl);
            eq = st3 == 0 && cb2 == dl && !memcmp(aux, in, dl);
        }
        snprintf(v, vn, "cipher:%u:%d:%lu:%lu:%lX:%08lX:%08lX:%lu:%08X:%08lX:%d", s, S3.kmode[s], H(dl), H(ivl), H(fl), H(st),
                 H(st2), H(st2 == 0 ? cb : 0), st2 == 0 ? fnv(out, cb) : 0u, H(st3), eq);
    } else if (op == 11) {
        static const ULONG kNl[3] = { 12, 8, 16 };
        static const ULONG kTl[4] = { 16, 12, 4, 17 };
        static const ULONG kDl[3] = { 0, 16, 23 };
        if (!S3.k[s] || S3.kmode[s] != 2) { snprintf(v, vn, "gcm:%u:nokey", s); return; }
        BYTE nonce[16], tag[20], aad[16];
        fill_bytes(nonce, sizeof(nonce), d ^ 0x77u);
        fill_bytes(aad, sizeof(aad), d ^ 0x99u);
        memset(tag, 0, sizeof(tag));
        ULONG nl = kNl[b % 3], tl = kTl[c % 4], dl = kDl[(c >> 2) % 3], al = (d & 2) ? 13 : 0;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
        memset(&ai, 0, sizeof(ai));
        ai.cbSize = sizeof(ai);
        ai.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
        ai.pbNonce = nonce; ai.cbNonce = nl;
        ai.pbAuthData = al ? aad : NULL; ai.cbAuthData = al;
        ai.pbTag = tag; ai.cbTag = tl;
        st = p_BCryptEncrypt(S3.k[s], dl ? in : NULL, dl, &ai, NULL, 0, out, sizeof(out), &cb, 0);
        int eq = -1, flip = (d >> 4) & 1;
        if (st == 0) {
            if (flip) tag[0] ^= 1;
            st2 = p_BCryptDecrypt(S3.k[s], out, cb, &ai, NULL, 0, aux, sizeof(aux), &cb2, 0);
            eq = st2 == 0 && cb2 == dl && !memcmp(aux, in, dl);
        }
        snprintf(v, vn, "gcm:%u:%lu:%lu:%lu:%lu:%d:%08lX:%lu:%08X:%08X:%08lX:%d", s, H(nl), H(tl), H(dl), H(al), flip, H(st),
                 H(st == 0 ? cb : 0), st == 0 ? fnv(out, cb) : 0u, st == 0 ? fnv(tag + (flip ? 1 : 0), tl - (flip ? 1 : 0)) : 0u,
                 H(st2), eq);
    } else if (op == 12) {
        if (!S3.k[s]) { snprintf(v, vn, "xport:%u:nokey", s); return; }
        if (t == s) t = (s + 1) % 3;
        uint32_t bad = c % 5;
        uint32_t bh = 0;
        st = p_BCryptExportKey(S3.k[s], NULL, BCRYPT_KEY_DATA_BLOB, NULL, 0, &cb, 0);
        if (st == 0 && cb <= sizeof(out)) st2 = p_BCryptExportKey(S3.k[s], NULL, BCRYPT_KEY_DATA_BLOB, out, cb, &cb, 0);
        if (st2 == 0 && cb >= sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) && cb <= sizeof(out)) {
            bh = fnv(out, cb);
            ULONG blen = cb;
            BCRYPT_KEY_DATA_BLOB_HEADER *hd = (BCRYPT_KEY_DATA_BLOB_HEADER *)out;
            if (bad == 1) hd->dwMagic ^= 1;
            else if (bad == 2) hd->dwVersion = 7;
            else if (bad == 3) blen -= 1;
            else if (bad == 4) hd->cbKeyData += 4;
            BCRYPT_ALG_HANDLE ia = (d & 3) == 0 ? S3.hmac[0] : S3.aes[S3.kmode[s]];
            BCRYPT_KEY_HANDLE nk = NULL;
            st3 = p_BCryptImportKey(ia, NULL, BCRYPT_KEY_DATA_BLOB, &nk, NULL, 0, out, blen, 0);
            if (st3 == 0 && nk) {
                bc_key_free(t);
                S3.k[t] = nk;
                S3.kmode[t] = (d & 3) == 0 ? 1 : S3.kmode[s];
            }
        }
        snprintf(v, vn, "xport:%u:%u:%u:%u:%08lX:%lu:%08lX:%08X:%08lX", s, t, bad, (d & 3) == 0, H(st), H(st == 0 ? cb : 0),
                 H(st2), bh, H(st3));
    } else {
        int had = S3.k[s] != NULL;
        st = p_BCryptDestroyKey(S3.k[s]);
        S3.k[s] = NULL;
        snprintf(v, vn, "destroykey:%u:%d:%08lX", s, had, H(st));
    }
}

static void fuzz_bcrypt_kdf(void)
{
    const uint64_t seed = 0x42434B4446484D35ULL;
    HMODULE m = LoadLibraryA("bcrypt.dll");
    LOAD(m, BCryptOpenAlgorithmProvider); LOAD(m, BCryptCloseAlgorithmProvider); LOAD(m, BCryptGetProperty);
    LOAD(m, BCryptSetProperty); LOAD(m, BCryptCreateHash); LOAD(m, BCryptHashData); LOAD(m, BCryptFinishHash);
    LOAD(m, BCryptDuplicateHash); LOAD(m, BCryptDestroyHash); LOAD(m, BCryptDeriveKeyPBKDF2);
    LOAD(m, BCryptGenerateSymmetricKey); LOAD(m, BCryptKeyDerivation); LOAD(m, BCryptEncrypt); LOAD(m, BCryptDecrypt);
    LOAD(m, BCryptExportKey); LOAD(m, BCryptImportKey); LOAD(m, BCryptDestroyKey);
    int ok = p_BCryptOpenAlgorithmProvider && p_BCryptCloseAlgorithmProvider && p_BCryptGetProperty && p_BCryptSetProperty &&
             p_BCryptCreateHash && p_BCryptHashData && p_BCryptFinishHash && p_BCryptDuplicateHash && p_BCryptDestroyHash &&
             p_BCryptDeriveKeyPBKDF2 && p_BCryptGenerateSymmetricKey && p_BCryptKeyDerivation && p_BCryptEncrypt &&
             p_BCryptDecrypt && p_BCryptExportKey && p_BCryptImportKey && p_BCryptDestroyKey;
    memset(&S3, 0, sizeof(S3));
    for (int i = 0; ok && i < 5; i++) {
        ok = p_BCryptOpenAlgorithmProvider(&S3.hmac[i], kHashAlg[i], NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0 &&
             p_BCryptOpenAlgorithmProvider(&S3.plain[i], kHashAlg[i], NULL, 0) == 0;
    }
    for (int i = 0; ok && i < 3; i++) {
        ok = p_BCryptOpenAlgorithmProvider(&S3.aes[i], BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
             p_BCryptSetProperty(S3.aes[i], BCRYPT_CHAINING_MODE, (PUCHAR)wc(kAesMode[i]),
                                 (ULONG)((wcslen(kAesMode[i]) + 1) * sizeof(WCHAR)), 0) == 0;
    }
    if (ok && p_BCryptOpenAlgorithmProvider(&S3.hkdf, BCRYPT_HKDF_ALGORITHM, NULL, 0) != 0) S3.hkdf = NULL;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.bcrypt_kdf.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        bc_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (!p_BCryptDestroyHash) return;
    for (uint32_t i = 0; i < 3; i++) {
        if (S3.h[i]) p_BCryptDestroyHash(S3.h[i]);
        if (p_BCryptDestroyKey) bc_key_free(i);
    }
    for (int i = 0; i < 5; i++) {
        if (S3.hmac[i]) p_BCryptCloseAlgorithmProvider(S3.hmac[i], 0);
        if (S3.plain[i]) p_BCryptCloseAlgorithmProvider(S3.plain[i], 0);
    }
    for (int i = 0; i < 3; i++) if (S3.aes[i]) p_BCryptCloseAlgorithmProvider(S3.aes[i], 0);
    if (S3.hkdf) p_BCryptCloseAlgorithmProvider(S3.hkdf, 0);
}

/* =========================================================================
 * DOMAIN 4: ntdll virtual memory and pagefile sections (200 steps)
 * ========================================================================= */
typedef struct { PVOID BaseAddress; ULONG Attributes; LARGE_INTEGER Size; } SW_SBI;
static NTST (NTAPI *p_NtAllocateVirtualMemory)(HANDLE, PVOID *, ULONG_PTR, SIZE_T *, ULONG, ULONG);
static NTST (NTAPI *p_NtProtectVirtualMemory)(HANDLE, PVOID *, SIZE_T *, ULONG, ULONG *);
static NTST (NTAPI *p_NtQueryVirtualMemory)(HANDLE, PVOID, int, PVOID, SIZE_T, SIZE_T *);
static NTST (NTAPI *p_NtFreeVirtualMemory)(HANDLE, PVOID *, SIZE_T *, ULONG);
static NTST (NTAPI *p_NtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, SIZE_T *);
static NTST (NTAPI *p_NtCreateSection)(HANDLE *, ACCESS_MASK, PVOID, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
static NTST (NTAPI *p_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int,
                                          ULONG, ULONG);
static NTST (NTAPI *p_NtUnmapViewOfSection)(HANDLE, PVOID);
static NTST (NTAPI *p_NtExtendSection)(HANDLE, LARGE_INTEGER *);
static NTST (NTAPI *p_NtQuerySection)(HANDLE, int, PVOID, SIZE_T, SIZE_T *);
static NTST (NTAPI *p_NtClose)(HANDLE);

#define PG 4096u
#define CUR_PROC ((HANDLE)(LONG_PTR)-1)
typedef struct { BYTE *base; SIZE_T size; int taint; } VM_REG;
static struct {
    VM_REG r[4];            /* private allocations */
    HANDLE sec[2];
    VM_REG v[3];            /* mapped views */
    int vsec[3];
} S4;

static const ULONG kVmProt[8] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS, PAGE_EXECUTE_READ,
                                  PAGE_READWRITE | PAGE_GUARD, 0, 0x3, PAGE_READONLY | PAGE_GUARD };

/* State/Protect/Type/RegionSize of one page; RegionSize only for non-free memory (free sizes depend on layout). */
static NTST vm_query(VM_REG *g, SIZE_T off, MEMORY_BASIC_INFORMATION *mbi, char *o, size_t on)
{
    memset(mbi, 0, sizeof(*mbi));
    SIZE_T rl = 0;
    NTST st = p_NtQueryVirtualMemory(CUR_PROC, g->base + off, 0, mbi, sizeof(*mbi), &rl);
    if (st != 0) snprintf(o, on, "%08lX", H(st));
    else
        snprintf(o, on, "0:%lX:%lX:%lX:%lX:%lX:%d", H(mbi->State), H(mbi->Protect), H(mbi->Type), H(mbi->AllocationProtect),
                 H(mbi->State == MEM_FREE ? 0 : mbi->RegionSize), mbi->AllocationBase == (PVOID)g->base);
    return st;
}

/* Reads (and for plain read-write pages first writes) one page, but only where the query proves it is safe. */
static void vm_touch(VM_REG *g, SIZE_T off, uint32_t seed, char *o, size_t on)
{
    MEMORY_BASIC_INFORMATION mbi;
    char q[80];
    NTST st = vm_query(g, off, &mbi, q, sizeof(q));
    ULONG pr = mbi.Protect;
    int ours = st == 0 && mbi.State == MEM_COMMIT && mbi.AllocationBase == (PVOID)g->base && !(pr & (PAGE_GUARD | PAGE_NOCACHE));
    int rw = ours && (pr & 0xFF) == PAGE_READWRITE, ro = ours && ((pr & 0xFF) == PAGE_READONLY || (pr & 0xFF) == PAGE_EXECUTE_READ);
    BYTE *p = g->base + off;
    if (rw) { BYTE pat[64]; fill_bytes(pat, sizeof(pat), seed); memcpy(p + (seed % 64) * 32, pat, sizeof(pat)); }
    if (rw || ro) snprintf(o, on, "%s:%s:%08X", q, rw ? "rw" : "ro", g->taint ? 0u : fnv(p, PG));
    else snprintf(o, on, "%s:skip", q);
}

static VM_REG *vm_pick(uint32_t i) { return i < 4 ? &S4.r[i] : &S4.v[(i - 4) % 3]; }

static void vm_release(VM_REG *g)
{
    if (!g->base) return;
    PVOID bp = g->base;
    SIZE_T sz = 0;
    p_NtFreeVirtualMemory(CUR_PROC, &bp, &sz, MEM_RELEASE);
    memset(g, 0, sizeof(*g));
}

static void view_unmap(uint32_t i)
{
    if (S4.v[i].base) p_NtUnmapViewOfSection(CUR_PROC, S4.v[i].base);
    memset(&S4.v[i], 0, sizeof(S4.v[i]));
}

static void vm_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char q[96];
    MEMORY_BASIC_INFORMATION mbi;
    NTST st;
    if (op <= 1) {
        static const SIZE_T kSz[7] = { 1, PG, PG + 1, 65536, 0, 65536 + 123, 16 * PG };
        static const ULONG kTy[5] = { MEM_COMMIT | MEM_RESERVE, MEM_RESERVE, MEM_COMMIT, 0, MEM_RESET };
        uint32_t s = a % 4;
        SIZE_T sz = kSz[b % 7];
        ULONG ty = kTy[c % 5], pr = kVmProt[d % 8];
        PVOID bp = NULL;
        st = p_NtAllocateVirtualMemory(CUR_PROC, &bp, 0, &sz, ty, pr);
        if (st == 0 && bp) { vm_release(&S4.r[s]); S4.r[s].base = (BYTE *)bp; S4.r[s].size = sz; } /* failures keep the slot */
        snprintf(v, vn, "alloc:%u:%u:%lX:%lX:%08lX:%lu", s, b % 7, H(ty), H(pr), H(st), H(st == 0 ? sz : 0));
    } else if (op == 2) {
        uint32_t s = a % 4;
        VM_REG *g = &S4.r[s];
        if (!g->base) { snprintf(v, vn, "commit:%u:none", s); return; }
        SIZE_T pages = g->size / PG, off = (b % (pages + 1)) * PG + (c % 5 == 0 ? 100 : 0), sz = (d % 3 + 1) * PG - (d % 7 == 0);
        PVOID bp = g->base + off;
        st = p_NtAllocateVirtualMemory(CUR_PROC, &bp, 0, &sz, MEM_COMMIT, kVmProt[(d >> 4) % 8]);
        snprintf(v, vn, "commit:%u:%lu:%lX:%08lX:%lu:%d", s, H(off), H(kVmProt[(d >> 4) % 8]), H(st), H(st == 0 ? sz : 0),
                 st == 0 ? (BYTE *)bp == g->base + (off & ~(SIZE_T)(PG - 1)) : -1);
    } else if (op == 3) {
        uint32_t s = a % 7;
        VM_REG *g = vm_pick(s);
        if (!g->base) { snprintf(v, vn, "prot:%u:none", s); return; }
        SIZE_T off = (b % (g->size / PG + 1)) * PG, sz = (c % 3) * PG + (c % 4 == 3 ? 1 : 0);
        ULONG np = kVmProt[d % 8], old = 0xEEEE;
        PVOID bp = g->base + off;
        st = p_NtProtectVirtualMemory(CUR_PROC, &bp, &sz, np, &old);
        snprintf(v, vn, "prot:%u:%lu:%lX:%08lX:%lX:%lu", s, H(off), H(np), H(st), H(st == 0 ? old : 0), H(st == 0 ? sz : 0));
    } else if (op == 4) {
        uint32_t s = a % 7;
        VM_REG *g = vm_pick(s);
        if (!g->base) { snprintf(v, vn, "query:%u:none", s); return; }
        SIZE_T off = (b % (g->size / PG + 1)) * PG;
        if (off >= g->size) off = 0;
        if (c % 6 == 0) {
            SIZE_T rl = 0;
            st = p_NtQueryVirtualMemory(CUR_PROC, g->base + off, 0, &mbi, c % 12 == 0 ? 8 : sizeof(mbi) + 4, &rl);
            snprintf(v, vn, "query:%u:len:%08lX:%lu", s, H(st), H(st == 0 ? rl : 0));
        } else if (c % 6 == 1) {
            st = p_NtQueryVirtualMemory((HANDLE)(ULONG_PTR)0xDEAD0u, g->base, 0, &mbi, sizeof(mbi), NULL);
            snprintf(v, vn, "query:%u:badh:%08lX", s, H(st));
        } else {
            vm_query(g, off, &mbi, q, sizeof(q));
            snprintf(v, vn, "query:%u:%lu:%s", s, H(off), q);
        }
    } else if (op == 5) {
        uint32_t s = a % 7;
        VM_REG *g = vm_pick(s);
        if (!g->base) { snprintf(v, vn, "touch:%u:none", s); return; }
        SIZE_T off = (b % (g->size / PG + 1)) * PG;
        if (off + PG > g->size) off = 0;
        vm_touch(g, off, c, q, sizeof(q));
        snprintf(v, vn, "touch:%u:%lu:%s", s, H(off), q);
    } else if (op == 6) {
        uint32_t s = a % 7;
        VM_REG *g = vm_pick(s);
        if (!g->base) { snprintf(v, vn, "rvm:%u:none", s); return; }
        SIZE_T off = (b % (g->size / PG + 1)) * PG, n = 0xEEEE;
        BYTE buf[16];
        if (off >= g->size) off = 0;
        st = p_NtReadVirtualMemory(CUR_PROC, g->base + off, buf, sizeof(buf), &n);
        vm_query(g, off, &mbi, q, sizeof(q));
        snprintf(v, vn, "rvm:%u:%lu:%08lX:%lu:%s", s, H(off), H(st), H(n), q);
    } else if (op == 7) {
        static const ULONG kFt[4] = { MEM_RELEASE, MEM_DECOMMIT, 0, MEM_RELEASE | MEM_DECOMMIT };
        uint32_t s = a % 4;
        VM_REG *g = &S4.r[s];
        if (!g->base) { snprintf(v, vn, "free:%u:none", s); return; }
        ULONG ft = kFt[b % 4];
        SIZE_T off = (c % 3 == 0) ? PG : 0, sz = (d % 3) * PG;
        if (off >= g->size) off = 0;
        PVOID bp = g->base + off;
        st = p_NtFreeVirtualMemory(CUR_PROC, &bp, &sz, ft);
        if (st == 0 && ft == MEM_DECOMMIT && off == 0 && sz >= g->size) g->taint = 0; /* whole region comes back zeroed */
        vm_query(g, 0, &mbi, q, sizeof(q));
        int gone = mbi.State == MEM_FREE || (st == 0 && ft == MEM_RELEASE && off == 0 && sz == 0);
        snprintf(v, vn, "free:%u:%lX:%lu:%lu:%08lX:%lu:%s", s, H(ft), H(off), H(d % 3), H(st), H(st == 0 ? sz : 0), q);
        if (gone) memset(g, 0, sizeof(*g));
    } else if (op == 8) {
        uint32_t s = a % 4;
        VM_REG *g = &S4.r[s];
        if (!g->base) { snprintf(v, vn, "reset:%u:none", s); return; }
        SIZE_T off = (b % 3) * PG, sz = c % 4 == 0 ? 0 : PG;
        if (off >= g->size) off = 0;
        PVOID bp = g->base + off;
        st = p_NtAllocateVirtualMemory(CUR_PROC, &bp, 0, &sz, MEM_RESET, d & 1 ? PAGE_NOACCESS : PAGE_READWRITE);
        if (st == 0) g->taint = 1; /* reset pages may or may not keep their contents */
        vm_query(g, off, &mbi, q, sizeof(q));
        snprintf(v, vn, "reset:%u:%lu:%u:%08lX:%s", s, H(off), d & 1, H(st), q);
    } else if (op == 9) {
        static const LONGLONG kSs[5] = { PG, 2 * PG, 65536, 1, 0 };
        static const ULONG kSp[4] = { PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READWRITE, 0x3 };
        static const ULONG kAt[3] = { SEC_COMMIT, SEC_RESERVE, 0x1234 };
        uint32_t s = a % 2;
        LARGE_INTEGER ms;
        ms.QuadPart = kSs[b % 5];
        ULONG sp = kSp[c % 4], at = kAt[d % 3];
        if (S4.sec[s]) { p_NtClose(S4.sec[s]); S4.sec[s] = NULL; }
        HANDLE h = NULL;
        st = p_NtCreateSection(&h, SECTION_ALL_ACCESS, NULL, &ms, sp, at, NULL);
        if (st == 0) S4.sec[s] = h;
        snprintf(v, vn, "csec:%u:%lld:%lX:%lX:%08lX", s, (long long)kSs[b % 5], H(sp), H(at), H(st));
    } else if (op == 10) {
        uint32_t s = a % 2;
        SW_SBI sbi;
        SIZE_T rl = 0;
        memset(&sbi, 0, sizeof(sbi));
        st = p_NtQuerySection(S4.sec[s], 0, &sbi, b % 5 == 0 ? 4 : sizeof(sbi), &rl);
        snprintf(v, vn, "qsec:%u:%d:%08lX:%lu:%lX:%lld:%d", s, S4.sec[s] != NULL, H(st), H(rl), H(sbi.Attributes),
                 (long long)sbi.Size.QuadPart, sbi.BaseAddress == NULL);
    } else if (op == 11) {
        uint32_t s = a % 2;
        LARGE_INTEGER ns;
        ns.QuadPart = (LONGLONG)(b % 4) * PG + (c % 5 == 0 ? 7 : 0);
        st = p_NtExtendSection(S4.sec[s], &ns);
        snprintf(v, vn, "extsec:%u:%d:%u:%08lX:%lld", s, S4.sec[s] != NULL, b % 4, H(st), (long long)ns.QuadPart);
    } else if (op == 12) {
        static const ULONG kMp[4] = { PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS };
        static const LONGLONG kOff[4] = { 0, 0, 65536, PG };
        static const SIZE_T kVs[4] = { 0, PG, 0, 1 << 20 };
        uint32_t s = a % 2, vi = b % 3;
        LARGE_INTEGER off;
        off.QuadPart = kOff[c % 4];
        SIZE_T vs = kVs[(c >> 2) % 4];
        ULONG mp = kMp[d % 4];
        view_unmap(vi);
        PVOID bp = NULL;
        st = p_NtMapViewOfSection(S4.sec[s], CUR_PROC, &bp, 0, 0, &off, &vs, 2 /* ViewUnmap */, 0, mp);
        if (st >= 0 && bp) { S4.v[vi].base = (BYTE *)bp; S4.v[vi].size = vs; S4.vsec[vi] = (int)s; }
        snprintf(v, vn, "map:%u:%u:%u:%lX:%08lX:%lu", s, vi, c % 16, H(mp), H(st), H(st >= 0 ? vs : 0));
    } else if (op == 13) {
        uint32_t vi = a % 3, wi = b % 3;
        if (!S4.v[vi].base || !S4.v[wi].base) { snprintf(v, vn, "coher:%u:%u:none", vi, wi); return; }
        char q2[96];
        vm_touch(&S4.v[vi], 0, c, q, sizeof(q));
        vm_touch(&S4.v[wi], 0, c ^ 0x5A5Au, q2, sizeof(q2));
        snprintf(v, vn, "coher:%u:%u:%d:%s|%s", vi, wi, S4.vsec[vi] == S4.vsec[wi], q, q2);
    } else if (op == 14) {
        uint32_t vi = a % 3, mode = b % 3;
        volatile BYTE on_stack = 0; /* private memory, never a view */
        int had = mode != 2 && S4.v[vi].base != NULL;
        PVOID addr = had ? S4.v[vi].base + (mode == 1 ? 1 : 0) : (PVOID)&on_stack;
        st = p_NtUnmapViewOfSection(CUR_PROC, addr);
        if (st == 0 && had) memset(&S4.v[vi], 0, sizeof(S4.v[vi]));
        snprintf(v, vn, "unmap:%u:%u:%d:%08lX", vi, mode, had, H(st));
    } else {
        uint32_t s = a % 2;
        int had = S4.sec[s] != NULL;
        st = had ? p_NtClose(S4.sec[s]) : p_NtClose((HANDLE)(ULONG_PTR)0xDEAD0u);
        S4.sec[s] = NULL;
        snprintf(v, vn, "close:%u:%d:%08lX", s, had, H(st));
    }
}

static void fuzz_nt_vm_sec(void)
{
    const uint64_t seed = 0x4E54564D53454335ULL;
    HMODULE m = GetModuleHandleA("ntdll.dll");
    LOAD(m, NtAllocateVirtualMemory); LOAD(m, NtProtectVirtualMemory); LOAD(m, NtQueryVirtualMemory);
    LOAD(m, NtFreeVirtualMemory); LOAD(m, NtReadVirtualMemory); LOAD(m, NtCreateSection); LOAD(m, NtMapViewOfSection);
    LOAD(m, NtUnmapViewOfSection); LOAD(m, NtExtendSection); LOAD(m, NtQuerySection); LOAD(m, NtClose);
    int ok = p_NtAllocateVirtualMemory && p_NtProtectVirtualMemory && p_NtQueryVirtualMemory && p_NtFreeVirtualMemory &&
             p_NtReadVirtualMemory && p_NtCreateSection && p_NtMapViewOfSection && p_NtUnmapViewOfSection &&
             p_NtExtendSection && p_NtQuerySection && p_NtClose;
    memset(&S4, 0, sizeof(S4));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[240];
        snprintf(k, sizeof(k), "fuzz.nt_vm_sec.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        vm_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (!ok) return;
    for (uint32_t i = 0; i < 3; i++) view_unmap(i);
    for (int i = 0; i < 4; i++) vm_release(&S4.r[i]);
    for (int i = 0; i < 2; i++) if (S4.sec[i]) p_NtClose(S4.sec[i]);
}

/* =========================================================================
 * DOMAIN 5: gdi32 brushes, pens, drawing and clipping on a 32x32 DIB (200 steps)
 * ========================================================================= */
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL (WINAPI *p_DeleteDC)(HDC);
static HBITMAP (WINAPI *p_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
static HBITMAP (WINAPI *p_CreateBitmap)(int, int, UINT, UINT, const void *);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static HBRUSH (WINAPI *p_CreateSolidBrush)(COLORREF);
static HBRUSH (WINAPI *p_CreateHatchBrush)(int, COLORREF);
static HBRUSH (WINAPI *p_CreatePatternBrush)(HBITMAP);
static HPEN (WINAPI *p_CreatePen)(int, int, COLORREF);
static HPEN (WINAPI *p_ExtCreatePen)(DWORD, DWORD, const LOGBRUSH *, DWORD, const DWORD *);
static int (WINAPI *p_GetObjectW)(HANDLE, int, void *);
static HGDIOBJ (WINAPI *p_GetCurrentObject)(HDC, UINT);
static HGDIOBJ (WINAPI *p_GetStockObject)(int);
static COLORREF (WINAPI *p_SetPixel)(HDC, int, int, COLORREF);
static COLORREF (WINAPI *p_GetPixel)(HDC, int, int);
static int (WINAPI *p_FillRect)(HDC, const RECT *, HBRUSH);
static BOOL (WINAPI *p_Rectangle)(HDC, int, int, int, int);
static BOOL (WINAPI *p_Ellipse)(HDC, int, int, int, int);
static BOOL (WINAPI *p_Polygon)(HDC, const POINT *, int);
static BOOL (WINAPI *p_MoveToEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_LineTo)(HDC, int, int);
static BOOL (WINAPI *p_PatBlt)(HDC, int, int, int, int, DWORD);
static BOOL (WINAPI *p_BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
static int (WINAPI *p_IntersectClipRect)(HDC, int, int, int, int);
static int (WINAPI *p_ExcludeClipRect)(HDC, int, int, int, int);
static int (WINAPI *p_SelectClipRgn)(HDC, HRGN);
static int (WINAPI *p_GetClipBox)(HDC, RECT *);
static HRGN (WINAPI *p_CreateRectRgn)(int, int, int, int);
static BOOL (WINAPI *p_GdiFlush)(void);
static int (WINAPI *p_SetBkMode)(HDC, int);
static COLORREF (WINAPI *p_SetBkColor)(HDC, COLORREF);
static int (WINAPI *p_SetROP2)(HDC, int);

#define GD_W 32
static const COLORREF kGdCol[8] = { RGB(0, 0, 0), RGB(255, 255, 255), RGB(255, 0, 0), RGB(0, 255, 0),
                                    RGB(0, 0, 255), RGB(18, 52, 86), RGB(200, 100, 50), RGB(1, 2, 3) };

static struct {
    HDC dc, src;
    HBITMAP bmp, sbmp, pat, oldbmp, oldsbmp;
    void *bits, *sbits;
    HBRUSH br[4];
    HPEN pen[4];
    HGDIOBJ oldbr, oldpen;
} S5;

static uint32_t gd_hash(void)
{
    p_GdiFlush();
    return fnv(S5.bits, GD_W * GD_W * 4);
}

/* Index of the slot holding the DC's current object (-1 none, 8 the stock default). */
static int gd_cur(UINT ty)
{
    HGDIOBJ cur = p_GetCurrentObject(S5.dc, ty);
    for (int i = 0; i < 4; i++)
        if (cur && cur == (ty == OBJ_BRUSH ? (HGDIOBJ)S5.br[i] : (HGDIOBJ)S5.pen[i])) return i;
    return cur == (ty == OBJ_BRUSH ? S5.oldbr : S5.oldpen) ? 8 : -1;
}

static void gd_del(int pen, uint32_t i, int keep_selected)
{
    HGDIOBJ o = pen ? (HGDIOBJ)S5.pen[i] : (HGDIOBJ)S5.br[i];
    if (!o) return;
    if (!keep_selected && p_GetCurrentObject(S5.dc, pen ? OBJ_PEN : OBJ_BRUSH) == o)
        p_SelectObject(S5.dc, pen ? S5.oldpen : S5.oldbr);
    p_DeleteObject(o);
    if (pen) S5.pen[i] = NULL; else S5.br[i] = NULL;
}

static void gd_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int x0 = (int)(c % 40) - 4, y0 = (int)((c >> 6) % 40) - 4, x1 = (int)(d % 40) - 4, y1 = (int)((d >> 6) % 40) - 4;
    COLORREF col = kGdCol[b % 8];
    uint32_t s = a % 4;
    if (op == 0) {
        uint32_t kind = b % 4;
        HBRUSH h = NULL;
        gd_del(0, s, 0);
        if (kind == 0) h = p_CreateSolidBrush(kGdCol[c % 8]);
        else if (kind == 1) h = p_CreateHatchBrush((int)(c % 8), kGdCol[d % 8]);
        else if (kind == 2) h = p_CreatePatternBrush(c % 5 == 0 ? NULL : S5.pat);
        else h = p_CreateSolidBrush(0x01000000u | (c % 16)); /* palette-index colour */
        S5.br[s] = h;
        LOGBRUSH lb;
        memset(&lb, 0xCC, sizeof(lb));
        int r = h ? p_GetObjectW(h, sizeof(lb), &lb) : -1;
        snprintf(v, vn, "brush:%u:%u:%u:%d:%d:%u:%06lX:%lX", s, kind, c % 8, h != NULL, r, r > 0 ? lb.lbStyle : 99u,
                 H(r > 0 ? lb.lbColor : 0), H(r > 0 && lb.lbStyle != BS_PATTERN ? lb.lbHatch : 0));
    } else if (op == 1) {
        static const int kPs[6] = { PS_SOLID, PS_DASH, PS_DOT, PS_NULL, PS_INSIDEFRAME, 9 };
        uint32_t kind = b % 3;
        HPEN h = NULL;
        gd_del(1, s, 0);
        if (kind == 0) h = p_CreatePen(kPs[c % 6], (int)(d % 4), kGdCol[(d >> 2) % 8]);
        else {
            LOGBRUSH lb = { BS_SOLID, kGdCol[(d >> 2) % 8], 0 };
            static const DWORD kSty[2] = { 2, 3 };
            static const DWORD kCap[3] = { PS_ENDCAP_ROUND, PS_ENDCAP_SQUARE, PS_ENDCAP_FLAT };
            static const DWORD kJoin[3] = { PS_JOIN_ROUND, PS_JOIN_BEVEL, PS_JOIN_MITER };
            DWORD style = kind == 1 ? PS_GEOMETRIC | PS_SOLID | kCap[c % 3] | kJoin[(c >> 2) % 3]
                                    : (c & 1 ? PS_COSMETIC | PS_USERSTYLE : PS_COSMETIC | PS_ALTERNATE);
            DWORD w = kind == 1 ? d % 5 : 1 + (c % 7 == 0);
            int user = (style & PS_STYLE_MASK) == PS_USERSTYLE;
            h = p_ExtCreatePen(style, w, &lb, user ? 2 : 0, user ? kSty : NULL);
        }
        S5.pen[s] = h;
        BYTE ob[64];
        memset(ob, 0, sizeof(ob));
        int r = h ? p_GetObjectW(h, sizeof(ob), ob) : -1;
        snprintf(v, vn, "pen:%u:%u:%u:%u:%d:%d:%08X", s, kind, c % 6, d % 5, h != NULL, r,
                 r == (int)sizeof(LOGPEN) ? fnv(ob, sizeof(LOGPEN)) : r > 0 ? fnv(ob, 4 * sizeof(DWORD)) : 0u);
    } else if (op == 2) {
        int pen = b & 1;
        HGDIOBJ o = (c % 9 == 0) ? p_GetStockObject(pen ? BLACK_PEN : GRAY_BRUSH)
                                 : pen ? (HGDIOBJ)S5.pen[s] : (HGDIOBJ)S5.br[s];
        int before = gd_cur(pen ? OBJ_PEN : OBJ_BRUSH);
        HGDIOBJ old = o ? p_SelectObject(S5.dc, o) : NULL;
        snprintf(v, vn, "select:%s:%u:%d:%d:%d:%d", pen ? "pen" : "brush", s, o != NULL, before, old != NULL,
                 gd_cur(pen ? OBJ_PEN : OBJ_BRUSH));
    } else if (op == 3) {
        int pen = b & 1, keep = c % 4 == 0;
        HGDIOBJ o = pen ? (HGDIOBJ)S5.pen[s] : (HGDIOBJ)S5.br[s];
        int sel = o && p_GetCurrentObject(S5.dc, pen ? OBJ_PEN : OBJ_BRUSH) == o;
        BOOL r = o ? TRUE : p_DeleteObject(c % 3 ? NULL : p_GetStockObject(WHITE_BRUSH));
        if (o) {
            if (!keep && sel) p_SelectObject(S5.dc, pen ? S5.oldpen : S5.oldbr);
            r = p_DeleteObject(o);
            if (pen) S5.pen[s] = NULL; else S5.br[s] = NULL;
        }
        snprintf(v, vn, "del:%s:%u:%d:%d:%d:%d:%d:%08X", pen ? "pen" : "brush", s, o != NULL, sel, keep, r,
                 gd_cur(pen ? OBJ_PEN : OBJ_BRUSH), gd_hash());
    } else if (op == 4) {
        COLORREF r = p_SetPixel(S5.dc, x0, y0, col);
        COLORREF g = p_GetPixel(S5.dc, x1, y1);
        snprintf(v, vn, "pixel:%d:%d:%u:%08lX:%d:%d:%08lX:%08X", x0, y0, b % 8, H(r), x1, y1, H(g), gd_hash());
    } else if (op == 5) {
        RECT rc = { x0, y0, x1, y1 };
        HBRUSH br = b % 5 == 0 ? (HBRUSH)p_GetStockObject(LTGRAY_BRUSH) : S5.br[s];
        int r = br ? p_FillRect(S5.dc, &rc, br) : -1;
        snprintf(v, vn, "fill:%d:%d:%d:%d:%d:%d:%08X", x0, y0, x1, y1, b % 5 == 0 ? -1 : (int)s, r, gd_hash());
    } else if (op == 6) {
        uint32_t sh = b % 4;
        BOOL r;
        if (sh == 0) r = p_Rectangle(S5.dc, x0, y0, x1, y1);
        else if (sh == 1) r = p_Ellipse(S5.dc, x0, y0, x1, y1);
        else if (sh == 2) {
            POINT pt[6];
            BYTE rnd[12];
            int n = 2 + (int)(a % 5);
            fill_bytes(rnd, sizeof(rnd), c ^ (d << 16));
            for (int i = 0; i < 6; i++) { pt[i].x = rnd[2 * i] % 40 - 4; pt[i].y = rnd[2 * i + 1] % 40 - 4; }
            r = p_Polygon(S5.dc, pt, a % 11 == 0 ? 1 : n);
        } else {
            POINT old = { -99, -99 };
            r = p_MoveToEx(S5.dc, x0, y0, &old) && p_LineTo(S5.dc, x1, y1);
        }
        snprintf(v, vn, "shape:%u:%d:%d:%d:%d:%d:%d:%d:%08X", sh, x0, y0, x1, y1, r, gd_cur(OBJ_PEN), gd_cur(OBJ_BRUSH),
                 gd_hash());
    } else if (op == 7) {
        static const DWORD kRop[5] = { PATCOPY, PATINVERT, DSTINVERT, BLACKNESS, WHITENESS };
        BOOL r = p_PatBlt(S5.dc, x0, y0, x1 - x0, y1 - y0, kRop[b % 5]);
        snprintf(v, vn, "patblt:%d:%d:%d:%d:%u:%d:%08X", x0, y0, x1 - x0, y1 - y0, b % 5, r, gd_hash());
    } else if (op == 8) {
        static const DWORD kRop[6] = { SRCCOPY, SRCINVERT, BLACKNESS, WHITENESS, SRCAND, NOTSRCCOPY };
        int sx = (int)(a % 20) - 2, sy = (int)((a >> 5) % 20) - 2;
        BOOL r = p_BitBlt(S5.dc, x0, y0, (int)(d % 24), (int)((d >> 5) % 24), S5.src, sx, sy, kRop[b % 6]);
        snprintf(v, vn, "bitblt:%d:%d:%u:%u:%d:%d:%u:%d:%08X", x0, y0, d % 24, (d >> 5) % 24, sx, sy, b % 6, r, gd_hash());
    } else if (op == 9) {
        uint32_t sub = b % 4;
        int r;
        if (sub == 0) r = p_IntersectClipRect(S5.dc, x0, y0, x1, y1);
        else if (sub == 1) r = p_ExcludeClipRect(S5.dc, x0, y0, x1, y1);
        else if (sub == 2) r = p_SelectClipRgn(S5.dc, NULL);
        else {
            HRGN rg = p_CreateRectRgn(x0, y0, x1, y1);
            r = rg ? p_SelectClipRgn(S5.dc, rg) : -1;
            if (rg) p_DeleteObject(rg);
        }
        RECT box = { -1, -1, -1, -1 };
        int t = p_GetClipBox(S5.dc, &box);
        snprintf(v, vn, "clip:%u:%d:%d:%d:%d:%d:%d:%ld,%ld,%ld,%ld", sub, x0, y0, x1, y1, r, t, (long)box.left, (long)box.top,
                 (long)box.right, (long)box.bottom);
    } else {
        uint32_t sub = b % 3;
        int r;
        if (sub == 0) r = p_SetBkMode(S5.dc, c & 1 ? TRANSPARENT : OPAQUE);
        else if (sub == 1) r = (int)p_SetBkColor(S5.dc, kGdCol[c % 8]);
        else r = p_SetROP2(S5.dc, (int)(c % 18));
        snprintf(v, vn, "state:%u:%u:%d:%08X", sub, c % 18, r, gd_hash());
    }
}

static void fuzz_gdi_draw(void)
{
    const uint64_t seed = 0x4744494452415735ULL;
    HMODULE g = LoadLibraryA("gdi32.dll"), u = LoadLibraryA("user32.dll");
    LOAD(g, CreateCompatibleDC); LOAD(g, DeleteDC); LOAD(g, CreateDIBSection); LOAD(g, CreateBitmap); LOAD(g, SelectObject);
    LOAD(g, DeleteObject); LOAD(g, CreateSolidBrush); LOAD(g, CreateHatchBrush); LOAD(g, CreatePatternBrush);
    LOAD(g, CreatePen); LOAD(g, ExtCreatePen); LOAD(g, GetObjectW); LOAD(g, GetCurrentObject); LOAD(g, GetStockObject);
    LOAD(g, SetPixel); LOAD(g, GetPixel); LOAD(u, FillRect); LOAD(g, Rectangle); LOAD(g, Ellipse); LOAD(g, Polygon);
    LOAD(g, MoveToEx); LOAD(g, LineTo); LOAD(g, PatBlt); LOAD(g, BitBlt); LOAD(g, IntersectClipRect);
    LOAD(g, ExcludeClipRect); LOAD(g, SelectClipRgn); LOAD(g, GetClipBox); LOAD(g, CreateRectRgn); LOAD(g, GdiFlush);
    LOAD(g, SetBkMode); LOAD(g, SetBkColor); LOAD(g, SetROP2);
    int ok = p_CreateCompatibleDC && p_DeleteDC && p_CreateDIBSection && p_CreateBitmap && p_SelectObject &&
             p_DeleteObject && p_CreateSolidBrush && p_CreateHatchBrush && p_CreatePatternBrush && p_CreatePen &&
             p_ExtCreatePen && p_GetObjectW && p_GetCurrentObject && p_GetStockObject && p_SetPixel && p_GetPixel &&
             p_FillRect && p_Rectangle && p_Ellipse && p_Polygon && p_MoveToEx && p_LineTo && p_PatBlt && p_BitBlt &&
             p_IntersectClipRect && p_ExcludeClipRect && p_SelectClipRgn && p_GetClipBox && p_CreateRectRgn && p_GdiFlush &&
             p_SetBkMode && p_SetBkColor && p_SetROP2;
    memset(&S5, 0, sizeof(S5));
    if (ok) {
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = GD_W;
        bi.bmiHeader.biHeight = -GD_W;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        static const WORD kPat[8] = { 0xAA, 0x55, 0xAA, 0x55, 0xF0, 0x0F, 0xFF, 0x00 };
        S5.dc = p_CreateCompatibleDC(NULL);
        S5.src = p_CreateCompatibleDC(NULL);
        S5.bmp = p_CreateDIBSection(S5.dc, &bi, DIB_RGB_COLORS, &S5.bits, NULL, 0);
        S5.sbmp = p_CreateDIBSection(S5.src, &bi, DIB_RGB_COLORS, &S5.sbits, NULL, 0);
        S5.pat = p_CreateBitmap(8, 8, 1, 1, kPat);
        ok = S5.dc && S5.src && S5.bmp && S5.sbmp && S5.bits && S5.sbits && S5.pat;
        if (ok) {
            memset(S5.bits, 0, GD_W * GD_W * 4);
            fill_bytes((BYTE *)S5.sbits, GD_W * GD_W * 4, 0x5375u);
            S5.oldbmp = p_SelectObject(S5.dc, S5.bmp);
            S5.oldsbmp = p_SelectObject(S5.src, S5.sbmp);
            S5.oldbr = p_GetCurrentObject(S5.dc, OBJ_BRUSH);
            S5.oldpen = p_GetCurrentObject(S5.dc, OBJ_PEN);
        }
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.gdi_draw.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        gd_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (!p_SelectObject || !p_DeleteObject || !p_DeleteDC) return;
    if (S5.dc) {
        if (S5.oldbr) p_SelectObject(S5.dc, S5.oldbr);
        if (S5.oldpen) p_SelectObject(S5.dc, S5.oldpen);
        if (S5.oldbmp) p_SelectObject(S5.dc, S5.oldbmp);
    }
    if (S5.src && S5.oldsbmp) p_SelectObject(S5.src, S5.oldsbmp);
    for (int i = 0; i < 4; i++) {
        if (S5.br[i]) p_DeleteObject(S5.br[i]);
        if (S5.pen[i]) p_DeleteObject(S5.pen[i]);
    }
    if (S5.bmp) p_DeleteObject(S5.bmp);
    if (S5.sbmp) p_DeleteObject(S5.sbmp);
    if (S5.pat) p_DeleteObject(S5.pat);
    if (S5.dc) p_DeleteDC(S5.dc);
    if (S5.src) p_DeleteDC(S5.src);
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
    printf("# sweep75_oracle: 5 stateful ComCtl32-Controls/Ole32-Moniker-ROT/BCrypt-KDF/NtVM-Section/GDI-Draw fuzzers"
           " x 200 steps = 1000 transitions\n");
    fuzz_cc_ctrl2();
    fuzz_ole_moniker();
    fuzz_bcrypt_kdf();
    fuzz_nt_vm_sec();
    fuzz_gdi_draw();
    fflush(stdout);
    return 0;
}
