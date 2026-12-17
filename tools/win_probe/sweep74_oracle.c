/*
 * sweep74_oracle.c - Sweep Pack 74: User32-Controls/Advapi32-SID-ACL-SD/Ole32-PropertySet/GDI-Xform-Region/
 *                    Kernel32-FormatMessage-LCMap Fuzzer #40
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.user_ctrl    (200 steps): user32 EDIT (multi- and single-line), LISTBOX, COMBOBOX (drop-down list),
 *                                     BUTTON (3-state, checkbox, push), STATIC, SCROLLBAR children of a hidden parent:
 *                                     EM_SETSEL/GETSEL/REPLACESEL/GETLINECOUNT/LINEINDEX/LINELENGTH/SETLIMITTEXT/
 *                                     CANUNDO/UNDO, LB_ADD/INSERT/DELETE/RESET/SETCURSEL/GETTEXT/FINDSTRINGEXACT,
 *                                     CB_ADD/INSERT/SETCURSEL/FINDSTRING(EXACT)/RESETCONTENT, BM_SET/GETCHECK, SBM_*
 *   2. fuzz.adv_sid_ace  (200 steps): advapi32 AllocateAndInitializeSid/CreateWellKnownSid/CopySid/EqualSid/
 *                                     GetLengthSid/GetSidSubAuthority(Count)/IsValidSid, InitializeAcl/AddAccess
 *                                     {Allowed,Denied}Ace(Ex)/GetAclInformation/GetAce/DeleteAce/IsValidAcl, SD set/
 *                                     length/MakeSelfRelativeSD/MakeAbsoluteSD, AccessCheck with an impersonation token
 *                                     (ACE SIDs are never ones a runner token may or may not hold)
 *   3. fuzz.ole_propstg  (200 steps): ole32 StgCreateStorageEx/StgOpenStorageEx (STGFMT_STORAGE temp file) ->
 *                                     IPropertySetStorage Create/Open/Delete -> IPropertyStorage WriteMultiple/
 *                                     ReadMultiple/DeleteMultiple/Commit/Enum/Stat over VT_I4/UI4/I8/BOOL/LPSTR/LPWSTR/
 *                                     FILETIME/BLOB, PropVariantCopy/PropVariantClear/FreePropVariantArray
 *   4. fuzz.gdi_xform    (200 steps): gdi32 memory DC + 16x16 DIB: Set/GetGraphicsMode, Set/Get/ModifyWorldTransform,
 *                                     CombineTransform (dyadic matrices), LPtoDP/DPtoLP, MM_TEXT/MM_ANISOTROPIC extents
 *                                     and origins, CreateRectRgn/CombineRgn/OffsetRgn/PtInRegion/RectInRegion/EqualRgn/
 *                                     GetRegionData/GetRgnBox, SelectClipRgn/GetClipBox/GetClipRgn
 *   5. fuzz.k32_res_ver  (200 steps): kernel32 FormatMessageW FROM_STRING + ARGUMENT_ARRAY (%1, !d!, !04x!, !ls!, !hs!,
 *                                     *, %%, %0, %n, invalid specs, width limits, ALLOCATE_BUFFER, IGNORE_INSERTS),
 *                                     CompareStringOrdinal, FindStringOrdinal, LCMapStringEx (en-US, invariant, tr-TR)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, paths, user SIDs, timestamps, OS versions or display metrics.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <propidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357373453574545ULL;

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
    _snwprintf(out, n, L"%lssw74_%lu_%ls", g_tmpdir, (unsigned long)GetCurrentProcessId(), leaf);
    out[n - 1] = 0;
}


/* =========================================================================
 * DOMAIN 1: user32 standard controls on a hidden parent (200 steps)
 * ========================================================================= */
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p_UnregisterClassW)(const WCHAR *, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU,
                                        HINSTANCE, void *);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);

/* 0 multi-line edit, 1 single-line edit, 2 listbox, 3 combobox, 4 auto-3state, 5 auto-checkbox, 6 push button,
 * 7 static, 8 scrollbar. Multi-line edit has ES_AUTOHSCROLL: line breaks come only from CR LF, never from font
 * metrics. Lists are unsorted: no locale collation. */
#define UC_N 9
static struct {
    HWND parent, c[UC_N];
} S1;

static const WCHAR *const kEt[10] = { L"", L"hello", L"line1\r\nline2", L"a\r\nb\r\nc\r\n", L"tab\there",
                                      L"\x00E9\x00E8 unicode", L"0123456789abcdefghij", L"\r\n\r\n", L"x\ny", L"Hello" };

static LRESULT sm(uint32_t i, UINT m, WPARAM w, LPARAM l) { return p_SendMessageW(S1.c[i], m, w, l); }

static uint32_t uc_text(uint32_t i, int *len)
{
    WCHAR buf[512];
    buf[0] = 0;
    LRESULT n = sm(i, WM_GETTEXT, 512, (LPARAM)buf);
    *len = (int)n;
    return fnv(buf, n > 0 && n < 512 ? (size_t)n * 2 : 0);
}

static void uc_edit(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    uint32_t e = c % 3 == 0 ? 1 : 0;
    int tl;
    if (op == 0) {
        LRESULT r = sm(e, WM_SETTEXT, 0, (LPARAM)kEt[a % 10]);
        uint32_t h = uc_text(e, &tl);
        snprintf(v, vn, "settext:%u:%u:%ld:%d:%08X:%ld", e, a % 10, (long)r, tl, h, (long)sm(e, WM_GETTEXTLENGTH, 0, 0));
    } else if (op == 1) {
        static const int kSel[7] = { -1, 0, 1, 3, 5, 100, 2 };
        DWORD s = 0xEEEE, en = 0xEEEE;
        sm(e, EM_SETSEL, (WPARAM)(INT_PTR)kSel[a % 7], (LPARAM)kSel[b % 7]);
        LRESULT r = sm(e, EM_GETSEL, (WPARAM)&s, (b >> 3) % 3 ? (LPARAM)&en : 0);
        snprintf(v, vn, "sel:%u:%d:%d:%lX:%lu:%lu", e, kSel[a % 7], kSel[b % 7], (unsigned long)r, (unsigned long)s,
                 (b >> 3) % 3 ? (unsigned long)en : 99ul);
    } else if (op == 2) {
        LRESULT r = sm(e, EM_REPLACESEL, b % 2, (LPARAM)kEt[a % 10]);
        DWORD s = 0, en = 0;
        sm(e, EM_GETSEL, (WPARAM)&s, (LPARAM)&en);
        uint32_t h = uc_text(e, &tl);
        snprintf(v, vn, "repl:%u:%u:%u:%ld:%d:%08X:%lu:%lu", e, a % 10, b % 2, (long)r, tl, h, (unsigned long)s,
                 (unsigned long)en);
    } else if (op == 3) {
        int line = (int)(a % 7) - 1, ci = (int)(b % 22) - 1;
        LRESULT lc = sm(e, EM_GETLINECOUNT, 0, 0), li = sm(e, EM_LINEINDEX, (WPARAM)(INT_PTR)line, 0);
        LRESULT ll = sm(e, EM_LINELENGTH, (WPARAM)(INT_PTR)ci, 0), lfc = sm(e, EM_LINEFROMCHAR, (WPARAM)(INT_PTR)ci, 0);
        snprintf(v, vn, "lines:%u:%d:%d:%ld:%ld:%ld:%ld", e, line, ci, (long)lc, (long)li, (long)ll, (long)lfc);
    } else if (op == 4) {
        static const LONG kLim[5] = { 0, 5, 10, 30000, 1 };
        sm(e, EM_SETLIMITTEXT, (WPARAM)kLim[a % 5], 0);
        LRESULT g = sm(e, EM_GETLIMITTEXT, 0, 0);
        LRESULT r = b % 2 ? sm(e, EM_REPLACESEL, 0, (LPARAM)kEt[6]) : -2;
        uint32_t h = uc_text(e, &tl);
        snprintf(v, vn, "limit:%u:%ld:%lX:%ld:%d:%08X", e, (long)kLim[a % 5], (unsigned long)g, (long)r, tl, h);
    } else if (op == 5) {
        LRESULT cu = sm(e, EM_CANUNDO, 0, 0), u = -2;
        if (a % 4 == 0) sm(e, EM_EMPTYUNDOBUFFER, 0, 0);
        else u = sm(e, EM_UNDO, 0, 0);
        LRESULT cu2 = sm(e, EM_CANUNDO, 0, 0);
        uint32_t h = uc_text(e, &tl);
        snprintf(v, vn, "undo:%u:%u:%ld:%ld:%ld:%d:%08X", e, a % 4 == 0, (long)cu, (long)u, (long)cu2, tl, h);
    } else {
        static const WPARAM kCb[5] = { 0, 1, 4, 256, 2 };
        WCHAR buf[256];
        wmemset(buf, L'#', 256);
        LRESULT r = sm(e, WM_GETTEXT, kCb[a % 5], (LPARAM)buf);
        size_t hn = r >= 0 && (WPARAM)r < kCb[a % 5] ? (size_t)r + 1 : kCb[a % 5]; /* text + NUL only */
        snprintf(v, vn, "gettext:%u:%u:%ld:%08X", e, (unsigned)kCb[a % 5], (long)r, fnv(buf, hn * 2));
    }
}

static void uc_list(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    const WCHAR *s = kEt[1 + a % 9];
    WCHAR buf[512];
    if (op == 10 && (c >> 8) % 3) op = 7; /* adds outnumber deletes so the list fills up */
    if (op == 7) {
        LRESULT cnt = sm(2, LB_GETCOUNT, 0, 0), r;
        int idx = (int)(b % 6) - 1;
        r = c % 3 ? sm(2, LB_ADDSTRING, 0, (LPARAM)s) : sm(2, LB_INSERTSTRING, (WPARAM)(INT_PTR)idx, (LPARAM)s);
        snprintf(v, vn, "lbadd:%u:%u:%d:%ld:%ld:%ld", a % 9, c % 3 != 0, idx, (long)cnt, (long)r, (long)sm(2, LB_GETCOUNT, 0, 0));
    } else if (op == 8) {
        int idx = (int)(b % (uint32_t)(sm(2, LB_GETCOUNT, 0, 0) + 3)) - 1;
        LRESULT r = sm(2, LB_SETCURSEL, (WPARAM)(INT_PTR)idx, 0), g = sm(2, LB_GETCURSEL, 0, 0);
        LRESULT f = sm(2, LB_FINDSTRINGEXACT, (WPARAM)(INT_PTR)((int)(c % 4) - 1), (LPARAM)s);
        snprintf(v, vn, "lbsel:%d:%ld:%ld:%u:%d:%ld", idx, (long)r, (long)g, a % 9, (int)(c % 4) - 1, (long)f);
    } else if (op == 9) {
        int idx = (int)(b % (uint32_t)(sm(2, LB_GETCOUNT, 0, 0) + 2)) - 1;
        LRESULT l = sm(2, LB_GETTEXTLEN, (WPARAM)(INT_PTR)idx, 0), r = -9;
        buf[0] = 0;
        if (l >= 0 && l < 500) r = sm(2, LB_GETTEXT, (WPARAM)(INT_PTR)idx, (LPARAM)buf);
        snprintf(v, vn, "lbtext:%d:%ld:%ld:%08X", idx, (long)l, (long)r, r > 0 && r < 500 ? fnv(buf, (size_t)r * 2) : 0);
    } else {
        int idx = (int)(b % (uint32_t)(sm(2, LB_GETCOUNT, 0, 0) + 2)) - 1;
        LRESULT r = a % 13 == 0 ? sm(2, LB_RESETCONTENT, 0, 0) : sm(2, LB_DELETESTRING, (WPARAM)(INT_PTR)idx, 0);
        snprintf(v, vn, "lbdel:%d:%d:%ld:%ld:%ld", a % 13 == 0, idx, (long)r, (long)sm(2, LB_GETCOUNT, 0, 0),
                 (long)sm(2, LB_GETCURSEL, 0, 0));
    }
}

static void uc_combo(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    const WCHAR *s = kEt[1 + a % 9];
    int tl;
    if (op == 13 && (c >> 8) % 2) op = 11;
    if (op == 11) {
        int idx = (int)(b % 6) - 1;
        LRESULT r = c % 3 ? sm(3, CB_ADDSTRING, 0, (LPARAM)s) : sm(3, CB_INSERTSTRING, (WPARAM)(INT_PTR)idx, (LPARAM)s);
        snprintf(v, vn, "cbadd:%u:%u:%d:%ld:%ld", a % 9, c % 3 != 0, idx, (long)r, (long)sm(3, CB_GETCOUNT, 0, 0));
    } else if (op == 12) {
        int idx = (int)(b % (uint32_t)(sm(3, CB_GETCOUNT, 0, 0) + 3)) - 1;
        LRESULT r = sm(3, CB_SETCURSEL, (WPARAM)(INT_PTR)idx, 0), g = sm(3, CB_GETCURSEL, 0, 0);
        uint32_t h = uc_text(3, &tl);
        snprintf(v, vn, "cbsel:%d:%ld:%ld:%d:%08X", idx, (long)r, (long)g, tl, h);
    } else {
        static const WCHAR *const kF[4] = { L"HELLO", L"hel", L"", L"line1\r\nline2" };
        LRESULT f, r = -2;
        if (a % 13 == 0) r = sm(3, CB_RESETCONTENT, 0, 0);
        f = sm(3, CB_FINDSTRINGEXACT, (WPARAM)(INT_PTR)((int)(c % 5) - 1), (LPARAM)kF[b % 4]);
        LRESULT f2 = sm(3, CB_FINDSTRING, (WPARAM)(INT_PTR)-1, (LPARAM)kF[b % 4]);
        snprintf(v, vn, "cbfind:%u:%ld:%u:%d:%ld:%ld:%ld", a % 13 == 0, (long)r, b % 4, (int)(c % 5) - 1, (long)f,
                 (long)f2, (long)sm(3, CB_GETCOUNT, 0, 0));
    }
}

static void uc_misc(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    if (op == 14) {
        uint32_t bt = 4 + a % 3;
        WPARAM st = b % 5; /* 3 and 4 are not BST_* values */
        sm(bt, BM_SETCHECK, st, 0);
        LRESULT g = sm(bt, BM_GETCHECK, 0, 0), gs = sm(bt, BM_GETSTATE, 0, 0);
        snprintf(v, vn, "check:%u:%u:%ld:%lX", bt, (unsigned)st, (long)g, (unsigned long)(gs & 0x3));
    } else if (op == 15) {
        int tl;
        LRESULT r = c % 2 ? sm(7, WM_SETTEXT, 0, (LPARAM)kEt[a % 10]) : -2;
        uint32_t h = uc_text(7, &tl);
        snprintf(v, vn, "static:%u:%u:%ld:%d:%08X:%ld", c % 2, a % 10, (long)r, tl, h, (long)sm(7, WM_GETTEXTLENGTH, 0, 0));
    } else {
        static const int kR[6] = { 0, -10, 5, 100, 32767, -1 };
        int mn = kR[a % 6], mx = kR[b % 6], pos = (int)(c % 130) - 15;
        LRESULT r1 = -2, r2, gp;
        if (c % 4 == 0) r1 = sm(8, SBM_SETRANGE, (WPARAM)(INT_PTR)mn, (LPARAM)mx);
        r2 = sm(8, SBM_SETPOS, (WPARAM)(INT_PTR)pos, FALSE);
        gp = sm(8, SBM_GETPOS, 0, 0);
        INT gmn = -77, gmx = -77;
        sm(8, SBM_GETRANGE, (WPARAM)&gmn, (LPARAM)&gmx);
        SCROLLINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = SIF_ALL;
        LRESULT gi = sm(8, SBM_GETSCROLLINFO, 0, (LPARAM)&si);
        snprintf(v, vn, "sb:%d:%d:%d:%ld:%ld:%ld:%d:%d:%ld:%d:%d:%u:%d", c % 4 == 0 ? mn : 0, c % 4 == 0 ? mx : 0, pos,
                 (long)r1, (long)r2, (long)gp, gmn, gmx, (long)gi, si.nMin, si.nMax, si.nPage, si.nPos);
    }
}

static void fuzz_user_ctrl(void)
{
    const uint64_t seed = 0x55534552435452ULL;
    HMODULE us = LoadLibraryA("user32.dll");
    LOAD(us, SendMessageW); LOAD(us, RegisterClassExW); LOAD(us, UnregisterClassW); LOAD(us, CreateWindowExW);
    LOAD(us, DestroyWindow); LOAD(us, DefWindowProcW);
    int ok = p_SendMessageW && p_RegisterClassExW && p_UnregisterClassW && p_CreateWindowExW && p_DestroyWindow &&
             p_DefWindowProcW;
    HINSTANCE inst = GetModuleHandleW(NULL);
    memset(&S1, 0, sizeof(S1));
    if (ok) {
        static const WCHAR *const kC[UC_N] = { L"EDIT", L"EDIT", L"LISTBOX", L"COMBOBOX", L"BUTTON", L"BUTTON", L"BUTTON",
                                               L"STATIC", L"SCROLLBAR" };
        static const DWORD kS[UC_N] = {
            ES_MULTILINE | ES_AUTOHSCROLL | ES_AUTOVSCROLL | ES_WANTRETURN, ES_AUTOHSCROLL,
            LBS_NOTIFY | LBS_HASSTRINGS | LBS_NOINTEGRALHEIGHT, CBS_DROPDOWNLIST | CBS_HASSTRINGS, BS_AUTO3STATE,
            BS_AUTOCHECKBOX, BS_PUSHBUTTON, SS_LEFT, SBS_HORZ };
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = p_DefWindowProcW;
        wc.hInstance = inst;
        wc.lpszClassName = L"Sw74Parent";
        p_RegisterClassExW(&wc);
        S1.parent = p_CreateWindowExW(0, L"Sw74Parent", L"sw74", WS_OVERLAPPEDWINDOW, 0, 0, 320, 240, NULL, NULL, inst, NULL);
        for (int i = 0; i < UC_N && S1.parent; i++) {
            S1.c[i] = p_CreateWindowExW(0, kC[i], L"", WS_CHILD | kS[i], 4, 4 + i * 20, 240, i == 2 || i == 3 ? 120 : 18,
                                        S1.parent, (HMENU)(INT_PTR)(100 + i), inst, NULL);
            if (!S1.c[i]) ok = 0;
        }
        if (!S1.parent) ok = 0;
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.user_ctrl.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(17), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 6) uc_edit(op, a, b, c, v, sizeof(v));
        else if (op <= 10) uc_list(op, a, b, c, v, sizeof(v));
        else if (op <= 13) uc_combo(op, a, b, c, v, sizeof(v));
        else uc_misc(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S1.parent) p_DestroyWindow(S1.parent);
    if (p_UnregisterClassW) p_UnregisterClassW(L"Sw74Parent", inst);
}

/* =========================================================================
 * DOMAIN 2: advapi32 SIDs, ACLs, security descriptors, AccessCheck (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_AllocateAndInitializeSid)(SID_IDENTIFIER_AUTHORITY *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD,
                                                 DWORD, DWORD, DWORD, PSID *);
static void *(WINAPI *p_FreeSid)(PSID);
static BOOL (WINAPI *p_CreateWellKnownSid)(int, PSID, PSID, DWORD *);
static BOOL (WINAPI *p_CopySid)(DWORD, PSID, PSID);
static BOOL (WINAPI *p_EqualSid)(PSID, PSID);
static DWORD (WINAPI *p_GetLengthSid)(PSID);
static UCHAR *(WINAPI *p_GetSidSubAuthorityCount)(PSID);
static DWORD *(WINAPI *p_GetSidSubAuthority)(PSID, DWORD);
static BOOL (WINAPI *p_IsValidSid)(PSID);
static BOOL (WINAPI *p_InitializeAcl)(ACL *, DWORD, DWORD);
static BOOL (WINAPI *p_AddAccessAllowedAce)(ACL *, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAccessDeniedAce)(ACL *, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAccessAllowedAceEx)(ACL *, DWORD, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_GetAclInformation)(ACL *, void *, DWORD, int);
static BOOL (WINAPI *p_GetAce)(ACL *, DWORD, void **);
static BOOL (WINAPI *p_DeleteAce)(ACL *, DWORD);
static BOOL (WINAPI *p_IsValidAcl)(ACL *);
static BOOL (WINAPI *p_InitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
static BOOL (WINAPI *p_SetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, ACL *, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static DWORD (WINAPI *p_GetSecurityDescriptorLength)(PSECURITY_DESCRIPTOR);
static BOOL (WINAPI *p_MakeSelfRelativeSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *);
static BOOL (WINAPI *p_MakeAbsoluteSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *, ACL *, DWORD *, ACL *, DWORD *,
                                       PSID, DWORD *, PSID, DWORD *);
static BOOL (WINAPI *p_AccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, GENERIC_MAPPING *, PRIVILEGE_SET *, DWORD *,
                                    DWORD *, BOOL *);
static BOOL (WINAPI *p_OpenProcessToken)(HANDLE, DWORD, HANDLE *);
static BOOL (WINAPI *p_DuplicateToken)(HANDLE, int, HANDLE *);

/* SID buffers are large enough for any sub-authority count byte (8 + 255 * 4): garbage never reads past them.
 * Slots only ever hold SIDs that no process token contains (except Everyone), so AccessCheck does not depend on
 * the account or elevation of the runner; token-dependent well-known SIDs go to a scratch buffer. */
#define SID_BUF 1100
static struct {
    BYTE sid[4][SID_BUF], scratch[SID_BUF], sysid[SID_BUF];
    union { ACL acl; BYTE raw[1024]; } acl;
    union { SECURITY_DESCRIPTOR sd; BYTE raw[64]; } sd_abs, sd_abs2, chk;
    BYTE rel[2048], a2dacl[1024], a2sacl[256], a2own[SID_BUF], a2grp[SID_BUF];
    HANDLE tok, imp;
} S2;

static uint32_t sid_desc(PSID s)
{
    if (!p_IsValidSid(s)) return 0;
    DWORD l = p_GetLengthSid(s);
    return l <= SID_BUF ? fnv(s, l) : 1;
}

static void sid_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    BOOL r;
    DWORD gle;
    uint32_t s = a % 4;
    if (op == 0) {
        static const BYTE kAuth[5] = { 0, 1, 5, 16, 15 };
        static const DWORD kSub0[5] = { 0, 18, 21, 32, 0x7FFF };
        static const DWORD kSubN[5] = { 1001, 500, 513, 12345, 0 };
        SID_IDENTIFIER_AUTHORITY au;
        memset(&au, 0, sizeof(au));
        au.Value[5] = kAuth[b % 5];
        BYTE cnt = (BYTE)(c % 10); /* 9: more than SID_MAX_SUB_AUTHORITIES */
        DWORD sa[8];
        sa[0] = kSub0[(c >> 4) % 5];
        for (int i = 1; i < 8; i++) sa[i] = kSubN[(c >> (4 + i)) % 5];
        PSID p = NULL;
        SetLastError(GLE_SENTINEL);
        r = p_AllocateAndInitializeSid(&au, cnt, sa[0], sa[1], sa[2], sa[3], sa[4], sa[5], sa[6], sa[7], &p);
        gle = GetLastError();
        BOOL cr = -1;
        if (r && p) { cr = p_CopySid(SID_BUF, S2.sid[s], p); p_FreeSid(p); }
        snprintf(v, vn, "alloc:%u:%u:%u:%d:%lu:%d:%08X", s, kAuth[b % 5], cnt, r, r ? 0ul : (unsigned long)gle, cr,
                 sid_desc(S2.sid[s]));
    } else if (op == 1) {
        /* 0 Null 1 World 3 CreatorOwner 13 Anonymous 22 LocalSystem 23 LocalService 26 Admins 27 Users
         * 17 AuthenticatedUser 38 AccountAdministrator (needs a domain) 999 invalid */
        static const int kT[11] = { 0, 1, 3, 13, 22, 23, 26, 27, 17, 38, 999 };
        static const DWORD kCb[4] = { SID_BUF, 0, 8, 12 };
        int t = kT[b % 11];
        BYTE *dst = (t == 26 || t == 27 || t == 17) ? S2.scratch : S2.sid[s];
        DWORD cb = kCb[c % 4];
        SetLastError(GLE_SENTINEL);
        r = p_CreateWellKnownSid(t, (c >> 2) % 5 == 0 ? (PSID)S2.sid[(s + 1) % 4] : NULL, cb ? dst : NULL, &cb);
        gle = GetLastError();
        snprintf(v, vn, "wk:%u:%d:%u:%u:%d:%lu:%lu:%08X", dst == S2.scratch ? 9u : s, t, (c >> 2) % 5 == 0, c % 4, r,
                 r ? 0ul : (unsigned long)gle, (unsigned long)cb, r ? sid_desc(dst) : 0);
    } else if (op == 2) {
        static const DWORD kCb[4] = { SID_BUF, 0, 8, 16 };
        uint32_t d = b % 4;
        SetLastError(GLE_SENTINEL);
        r = p_CopySid(kCb[c % 4], S2.sid[d], S2.sid[s]);
        gle = GetLastError();
        snprintf(v, vn, "copy:%u:%u:%u:%d:%lu:%08X", s, d, c % 4, r, r ? 0ul : (unsigned long)gle, sid_desc(S2.sid[d]));
    } else {
        uint32_t t = b % 4;
        BOOL vs = p_IsValidSid(S2.sid[s]), eq = p_EqualSid(S2.sid[s], S2.sid[t]);
        int cnt = -1;
        DWORD len = 0, sub = 0xEEEE;
        if (vs) {
            len = p_GetLengthSid(S2.sid[s]);
            cnt = *p_GetSidSubAuthorityCount(S2.sid[s]);
            if (cnt > 0) sub = *p_GetSidSubAuthority(S2.sid[s], c % (DWORD)cnt);
        }
        snprintf(v, vn, "sidq:%u:%u:%d:%d:%lu:%d:%lu", s, t, vs, eq, (unsigned long)len, cnt, (unsigned long)sub);
    }
}

static void acl_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const DWORD kMask[7] = { FILE_READ_DATA, FILE_WRITE_DATA, 3, FILE_ALL_ACCESS, GENERIC_ALL, 0, FILE_GENERIC_READ };
    static const DWORD kRev[4] = { ACL_REVISION, ACL_REVISION_DS, 1, 5 };
    BOOL r;
    DWORD gle;
    SetLastError(GLE_SENTINEL);
    if (op == 4) {
        static const DWORD kSz[7] = { 7, 8, 40, 64, 200, 1024, 0x10000 };
        r = p_InitializeAcl(&S2.acl.acl, kSz[a % 7], kRev[b % 4]);
        gle = GetLastError();
        snprintf(v, vn, "initacl:%lu:%lu:%d:%lu", (unsigned long)kSz[a % 7], (unsigned long)kRev[b % 4], r,
                 r ? 0ul : (unsigned long)gle);
    } else if (op == 5 || op == 6) {
        uint32_t s = a % 4, kind = op == 6 ? 2 : b % 2;
        DWORD mask = kMask[(b >> 1) % 7], rev = kRev[(c >> 6) % 4 == 0 ? (c >> 8) % 4 : 0];
        static const DWORD kFl[6] = { 0, OBJECT_INHERIT_ACE, CONTAINER_INHERIT_ACE, OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
                                      INHERITED_ACE, 0x80 /* invalid */ };
        DWORD fl = kFl[c % 6];
        if (kind == 0) r = p_AddAccessAllowedAce(&S2.acl.acl, rev, mask, S2.sid[s]);
        else if (kind == 1) r = p_AddAccessDeniedAce(&S2.acl.acl, rev, mask, S2.sid[s]);
        else r = p_AddAccessAllowedAceEx(&S2.acl.acl, rev, fl, mask, S2.sid[s]);
        gle = GetLastError();
        snprintf(v, vn, "addace:%u:%u:%lX:%lu:%lX:%d:%lu", kind, s, (unsigned long)mask, (unsigned long)rev,
                 kind == 2 ? (unsigned long)fl : 0ul, r, r ? 0ul : (unsigned long)gle);
    } else if (op == 7) {
        ACL_SIZE_INFORMATION si;
        ACL_REVISION_INFORMATION ri;
        memset(&si, 0xEE, sizeof(si));
        memset(&ri, 0xEE, sizeof(ri));
        uint32_t cls = a % 4; /* 1 Revision 2 Size, 0 and 3 invalid */
        DWORD len = b % 4 == 0 ? 4 : (cls == 1 ? sizeof(ri) : sizeof(si));
        r = p_GetAclInformation(&S2.acl.acl, cls == 1 ? (void *)&ri : (void *)&si, len, (int)cls);
        gle = GetLastError();
        BOOL va = p_IsValidAcl(&S2.acl.acl);
        snprintf(v, vn, "aclinfo:%u:%lu:%d:%lu:%lu:%lu:%lu:%lu:%d", cls, (unsigned long)len, r, r ? 0ul : (unsigned long)gle,
                 r && cls == 2 ? (unsigned long)si.AceCount : 0ul, r && cls == 2 ? (unsigned long)si.AclBytesInUse : 0ul,
                 r && cls == 2 ? (unsigned long)si.AclBytesFree : 0ul, r && cls == 1 ? (unsigned long)ri.AclRevision : 0ul, va);
    } else {
        DWORD idx = a % 7;
        void *ace = NULL;
        if (b % 3 == 0) {
            r = p_DeleteAce(&S2.acl.acl, idx);
            gle = GetLastError();
            snprintf(v, vn, "delace:%lu:%d:%lu", (unsigned long)idx, r, r ? 0ul : (unsigned long)gle);
            return;
        }
        r = p_GetAce(&S2.acl.acl, idx, &ace);
        gle = GetLastError();
        uint32_t h = 0;
        if (r && ace) {
            ACE_HEADER hd;
            memcpy(&hd, ace, sizeof(hd));
            h = hd.AceSize <= 1024 ? fnv(ace, hd.AceSize) : 1;
        }
        snprintf(v, vn, "getace:%lu:%d:%lu:%08X", (unsigned long)idx, r, r ? 0ul : (unsigned long)gle, h);
    }
}

static GENERIC_MAPPING g_fmap = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };

static void sd_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    BOOL r;
    DWORD gle;
    SetLastError(GLE_SENTINEL);
    if (op == 9) {
        uint32_t what = a % 5;
        if (what == 0) r = p_InitializeSecurityDescriptor(&S2.sd_abs.sd, b % 5 == 0 ? 2 : SECURITY_DESCRIPTOR_REVISION);
        else if (what == 1) r = p_SetSecurityDescriptorDacl(&S2.sd_abs.sd, b % 4 != 0, b % 3 ? &S2.acl.acl : NULL, c % 2);
        else if (what == 2) r = p_SetSecurityDescriptorOwner(&S2.sd_abs.sd, b % 5 ? (PSID)S2.sid[b % 4] : NULL, c % 2);
        else if (what == 3) r = p_SetSecurityDescriptorGroup(&S2.sd_abs.sd, b % 5 ? (PSID)S2.sid[b % 4] : NULL, c % 2);
        else r = p_SetSecurityDescriptorDacl(&S2.rel, TRUE, NULL, FALSE); /* self-relative input */
        gle = GetLastError();
        snprintf(v, vn, "sdset:%u:%u:%u:%d:%lu:%lu", what, b % 20, c % 2, r, r ? 0ul : (unsigned long)gle,
                 (unsigned long)p_GetSecurityDescriptorLength(&S2.sd_abs.sd));
    } else if (op == 10) {
        static const DWORD kCb[4] = { 2048, 0, 20, 40 };
        DWORD cb = kCb[b % 4];
        int src = a % 6 == 0;
        r = p_MakeSelfRelativeSD(src ? (PSECURITY_DESCRIPTOR)S2.rel : &S2.sd_abs.sd, cb ? S2.rel : NULL, &cb);
        gle = GetLastError();
        snprintf(v, vn, "mkrel:%d:%u:%d:%lu:%lu:%08X", src, b % 4, r, r ? 0ul : (unsigned long)gle, (unsigned long)cb,
                 r && cb <= 2048 ? fnv(S2.rel, cb) : 0);
    } else if (op == 11) {
        DWORD la = a % 4 ? sizeof(S2.sd_abs2) : 0, ld = b % 4 ? 1024 : 0, ls = 256, lo = c % 4 ? SID_BUF : 4, lg = SID_BUF;
        r = p_MakeAbsoluteSD(S2.rel, la ? &S2.sd_abs2.sd : NULL, &la, ld ? (ACL *)S2.a2dacl : NULL, &ld, (ACL *)S2.a2sacl, &ls,
                             lo > 4 ? (PSID)S2.a2own : NULL, &lo, (PSID)S2.a2grp, &lg);
        gle = GetLastError();
        snprintf(v, vn, "mkabs:%u:%u:%u:%d:%lu:%lu:%lu:%lu:%lu:%lu", a % 4 != 0, b % 4 != 0, c % 4 != 0, r,
                 r ? 0ul : (unsigned long)gle, (unsigned long)la, (unsigned long)ld, (unsigned long)ls, (unsigned long)lo,
                 (unsigned long)lg);
    } else {
        /* Owner and group are LocalSystem (in no runner token); the DACL is the fuzzed ACL or a NULL DACL. */
        static const DWORD kDes[8] = { FILE_READ_DATA, FILE_WRITE_DATA, 3, MAXIMUM_ALLOWED, GENERIC_READ, 0,
                                       READ_CONTROL, DELETE };
        static const DWORD kPl[3] = { 64, 0, sizeof(PRIVILEGE_SET) };
        BYTE ps[64];
        DWORD pl = kPl[c % 3], granted = 0xEEEE;
        BOOL status = 0xEE;
        uint32_t dm = b % 4; /* 0,1 fuzzed ACL 2 NULL DACL 3 no owner */
        p_InitializeSecurityDescriptor(&S2.chk.sd, SECURITY_DESCRIPTOR_REVISION);
        if (dm != 3) p_SetSecurityDescriptorOwner(&S2.chk.sd, S2.sysid, FALSE);
        p_SetSecurityDescriptorGroup(&S2.chk.sd, S2.sysid, FALSE);
        p_SetSecurityDescriptorDacl(&S2.chk.sd, TRUE, dm == 2 ? NULL : &S2.acl.acl, FALSE);
        HANDLE t = (c >> 2) % 6 == 0 ? S2.tok : (c >> 2) % 6 == 1 ? NULL : S2.imp;
        SetLastError(GLE_SENTINEL);
        r = p_AccessCheck(&S2.chk.sd, t, kDes[a % 8], &g_fmap, (PRIVILEGE_SET *)ps, &pl, &granted, &status);
        gle = GetLastError();
        snprintf(v, vn, "access:%u:%u:%u:%u:%d:%lu:%d:%lX", a % 8, dm, c % 3, (c >> 2) % 6 < 2 ? (c >> 2) % 6 : 2, r,
                 r && status ? 0ul : (unsigned long)gle, r ? status : -1, r ? (unsigned long)granted : 0ul);
    }
}

static void fuzz_adv_sid_ace(void)
{
    const uint64_t seed = 0x41445653494441ULL;
    HMODULE m = LoadLibraryA("advapi32.dll");
    LOAD(m, AllocateAndInitializeSid); LOAD(m, FreeSid); LOAD(m, CreateWellKnownSid); LOAD(m, CopySid); LOAD(m, EqualSid);
    LOAD(m, GetLengthSid); LOAD(m, GetSidSubAuthorityCount); LOAD(m, GetSidSubAuthority); LOAD(m, IsValidSid);
    LOAD(m, InitializeAcl); LOAD(m, AddAccessAllowedAce); LOAD(m, AddAccessDeniedAce); LOAD(m, AddAccessAllowedAceEx);
    LOAD(m, GetAclInformation); LOAD(m, GetAce); LOAD(m, DeleteAce); LOAD(m, IsValidAcl);
    LOAD(m, InitializeSecurityDescriptor); LOAD(m, SetSecurityDescriptorDacl); LOAD(m, SetSecurityDescriptorOwner);
    LOAD(m, SetSecurityDescriptorGroup); LOAD(m, GetSecurityDescriptorLength); LOAD(m, MakeSelfRelativeSD);
    LOAD(m, MakeAbsoluteSD); LOAD(m, AccessCheck); LOAD(m, OpenProcessToken); LOAD(m, DuplicateToken);
    int ok = p_AllocateAndInitializeSid && p_FreeSid && p_CreateWellKnownSid && p_CopySid && p_EqualSid && p_GetLengthSid &&
             p_GetSidSubAuthorityCount && p_GetSidSubAuthority && p_IsValidSid && p_InitializeAcl && p_AddAccessAllowedAce &&
             p_AddAccessDeniedAce && p_AddAccessAllowedAceEx && p_GetAclInformation && p_GetAce && p_DeleteAce &&
             p_IsValidAcl && p_InitializeSecurityDescriptor && p_SetSecurityDescriptorDacl && p_SetSecurityDescriptorOwner &&
             p_SetSecurityDescriptorGroup && p_GetSecurityDescriptorLength && p_MakeSelfRelativeSD && p_MakeAbsoluteSD &&
             p_AccessCheck && p_OpenProcessToken && p_DuplicateToken;
    memset(&S2, 0, sizeof(S2));
    if (ok) {
        DWORD cb = SID_BUF;
        p_CreateWellKnownSid(22 /* WinLocalSystemSid */, NULL, S2.sysid, &cb);
        cb = SID_BUF;
        p_CreateWellKnownSid(1 /* WinWorldSid */, NULL, S2.sid[0], &cb);
        p_InitializeAcl(&S2.acl.acl, 1024, ACL_REVISION);
        p_InitializeSecurityDescriptor(&S2.sd_abs.sd, SECURITY_DESCRIPTOR_REVISION);
        if (p_OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &S2.tok))
            p_DuplicateToken(S2.tok, 2 /* SecurityImpersonation */, &S2.imp);
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.adv_sid_ace.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 3) sid_step(op, a, b, c, v, sizeof(v));
        else if (op <= 8) acl_step(op, a, b, c, v, sizeof(v));
        else sd_step(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S2.imp) CloseHandle(S2.imp);
    if (S2.tok) CloseHandle(S2.tok);
}

/* =========================================================================
 * DOMAIN 3: ole32 compound-file property sets (200 steps)
 * ========================================================================= */
static HRESULT (WINAPI *p_StgCreateStorageEx)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **);
static HRESULT (WINAPI *p_StgOpenStorageEx)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **);
static HRESULT (WINAPI *p_PropVariantCopy)(PROPVARIANT *, const PROPVARIANT *);
static HRESULT (WINAPI *p_PropVariantClear)(PROPVARIANT *);
static HRESULT (WINAPI *p_FreePropVariantArray)(ULONG, PROPVARIANT *);
static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static void (WINAPI *p_CoTaskMemFree)(void *);

static const GUID G_IID_IStorage = { 0x0000000Bu, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID G_IID_IPropertySetStorage = { 0x0000013Au, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kFmt[3] = {
    { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } }, /* SummaryInformation */
    { 0xD5CDD502u, 0x2E9Cu, 0x101Bu, { 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE } }, /* DocSummaryInformation */
    { 0x5357A074u, 0x1111u, 0x2222u, { 0x80, 1, 2, 3, 4, 5, 6, 7 } } };

/* IUnknown 0 QI 2 Release. IStorage 9 Commit. IPropertySetStorage 3 Create 4 Open 5 Delete. IPropertyStorage
 * 3 ReadMultiple 4 WriteMultiple 5 DeleteMultiple 9 Commit 11 Enum 14 Stat. IEnumSTATPROPSTG 3 Next. */
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PssCreate)(void *, const GUID *, const GUID *, DWORD, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PssOpen)(void *, const GUID *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PssDel)(void *, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsRead)(void *, ULONG, const PROPSPEC *, PROPVARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsWrite)(void *, ULONG, const PROPSPEC *, const PROPVARIANT *, PROPID);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsDel)(void *, ULONG, const PROPSPEC *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsEnum)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsStat)(void *, STATPROPSETSTG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EnNext)(void *, ULONG, STATPROPSTG *, ULONG *);

#define STG_RWX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)

static struct {
    WCHAR path[MAX_PATH + 40];
    void *stg, *pss, *ps;
    uint32_t psf;           /* fmtid index of ps */
} S3;

static const WCHAR *const kPn[3] = { L"SweepName", L"other", L"Z" };

static uint32_t pv_hash(uint32_t h, const PROPVARIANT *p)
{
    h = fnv_acc(h, &p->vt, sizeof(p->vt));
    switch (p->vt) {
    case VT_I4: case VT_UI4: return fnv_acc(h, &p->lVal, 4);
    case VT_I8: return fnv_acc(h, &p->hVal, 8);
    case VT_BOOL: return fnv_acc(h, &p->boolVal, sizeof(p->boolVal));
    case VT_FILETIME: return fnv_acc(h, &p->filetime, 8);
    case VT_LPSTR: return p->pszVal ? fnv_acc(h, p->pszVal, strlen(p->pszVal)) : h;
    case VT_LPWSTR: return p->pwszVal ? fnv_acc(h, p->pwszVal, wcslen(p->pwszVal) * 2) : h;
    case VT_BLOB: h = fnv_acc(h, &p->blob.cbSize, 4); return p->blob.pBlobData && p->blob.cbSize <= 4096 ? fnv_acc(h, p->blob.pBlobData, p->blob.cbSize) : h;
    default: return h;
    }
}

static void ps_specs(uint32_t r, PROPSPEC *sp)
{
    for (int i = 0; i < 3; i++, r = r * 2654435761u + 7u) {
        if ((r >> 3) % 5 == 4) { sp[i].ulKind = PRSPEC_LPWSTR; sp[i].lpwstr = (LPOLESTR)(ULONG_PTR)kPn[(r >> 6) % 3]; }
        else { sp[i].ulKind = PRSPEC_PROPID; sp[i].propid = 2 + (r >> 6) % 8; }
    }
}

static void stg_release(void)
{
    com_rel(S3.ps); S3.ps = NULL;
    com_rel(S3.pss); S3.pss = NULL;
    com_rel(S3.stg); S3.stg = NULL;
}

static void ole_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static char s_a[] = "ansi-74";
    static WCHAR s_w[] = L"wide-74";
    static BYTE s_blob[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    HRESULT hr, h2 = 0;
    if (op == 0 || !S3.stg) {
        stg_release();
        int cr = a % 3 == 0 || op != 0;
        if (cr) hr = p_StgCreateStorageEx(S3.path, STGM_CREATE | STG_RWX, 0 /* STGFMT_STORAGE */, 0, NULL, NULL,
                                          &G_IID_IStorage, &S3.stg);
        else hr = p_StgOpenStorageEx(S3.path, STG_RWX, 0, 0, NULL, NULL, &G_IID_IStorage, &S3.stg);
        if (S3.stg) h2 = VCALL(S3.stg, 0, PFN_QI)(S3.stg, &G_IID_IPropertySetStorage, &S3.pss);
        snprintf(v, vn, "open:%d:%08lX:%08lX:%d", cr, H(hr), H(h2), S3.pss != NULL);
        return;
    }
    if (!S3.pss) { snprintf(v, vn, "nopss"); return; }
    if (op == 3 && c % 3) op = 2;     /* deleting a set is rarer than opening one */
    if (op >= 4 && !S3.ps) op = 1;    /* no open set: create one first */
    uint32_t f = a % 3;
    if (op == 1 || op == 2 || op == 3) {
        void *np = NULL;
        static const DWORD kFl[5] = { 0, 1 /* NONSIMPLE */, 2 /* ANSI */, 3, 4 /* UNBUFFERED */ };
        if (op == 1) hr = VCALL(S3.pss, 3, PFN_PssCreate)(S3.pss, &kFmt[f], NULL, kFl[b % 5],
                                                         (c % 4 ? STGM_CREATE : 0) | STG_RWX, &np);
        else if (op == 2) hr = VCALL(S3.pss, 4, PFN_PssOpen)(S3.pss, &kFmt[f], c % 4 ? STG_RWX : STGM_READ | STGM_SHARE_EXCLUSIVE, &np);
        else { com_rel(S3.ps); S3.ps = NULL; hr = VCALL(S3.pss, 5, PFN_PssDel)(S3.pss, &kFmt[f]); }
        if (SUCCEEDED(hr) && np) { com_rel(S3.ps); S3.ps = np; S3.psf = f; }
        else com_rel(np);
        snprintf(v, vn, "%s:%u:%u:%u:%08lX:%d", op == 1 ? "pcreate" : op == 2 ? "popen" : "pdelete", f, op == 1 ? b % 5 : 9u,
                 c % 4 != 0, H(hr), S3.ps != NULL);
        return;
    }
    if (!S3.ps) { snprintf(v, vn, "nops:%u", op); return; }  /* create failed */
    void *ps = S3.ps;
    PROPSPEC sp[3];
    ps_specs(b, sp);
    ULONG cnt = 1 + c % 3;
    if (op == 4 || op == 5) {
        PROPVARIANT pv[3];
        memset(pv, 0, sizeof(pv));
        for (ULONG i = 0; i < cnt; i++) {
            uint32_t r = (c >> (2 + 3 * i)) % 8, x = a ^ (b << i);
            switch (r) {
            case 0: pv[i].vt = VT_I4; pv[i].lVal = (LONG)x - 30000; break;
            case 1: pv[i].vt = VT_UI4; pv[i].ulVal = x * 77u; break;
            case 2: pv[i].vt = VT_I8; pv[i].hVal.QuadPart = -(LONGLONG)x << 20; break;
            case 3: pv[i].vt = VT_BOOL; pv[i].boolVal = x & 1 ? VARIANT_TRUE : VARIANT_FALSE; break;
            case 4: pv[i].vt = VT_LPSTR; pv[i].pszVal = s_a; break;
            case 5: pv[i].vt = VT_LPWSTR; pv[i].pwszVal = s_w; break;
            case 6: pv[i].vt = VT_FILETIME; pv[i].filetime.dwLowDateTime = 0x12345678u + x; pv[i].filetime.dwHighDateTime = 0x01D00000u; break;
            default: pv[i].vt = VT_BLOB; pv[i].blob.cbSize = x % 17; pv[i].blob.pBlobData = s_blob; break;
            }
        }
        hr = VCALL(ps, 4, PFN_PsWrite)(ps, cnt, sp, pv, 2 + (a >> 8) % 300);
        uint32_t h = 2166136261u;
        for (ULONG i = 0; i < cnt; i++) h = pv_hash(h, &pv[i]);
        snprintf(v, vn, "pwrite:%u:%lu:%08lX:%08X", S3.psf, (unsigned long)cnt, H(hr), h);
    } else if (op == 6) {
        PROPVARIANT pv[3], cp[3];
        memset(pv, 0, sizeof(pv));
        memset(cp, 0, sizeof(cp));
        hr = VCALL(ps, 3, PFN_PsRead)(ps, cnt, sp, pv);
        uint32_t h = 2166136261u, hc = 2166136261u;
        for (ULONG i = 0; i < cnt; i++) {
            h = pv_hash(h, &pv[i]);
            if (SUCCEEDED(hr)) { h2 = p_PropVariantCopy(&cp[i], &pv[i]); hc = pv_hash(hc, &cp[i]); }
        }
        if (SUCCEEDED(hr)) {
            p_FreePropVariantArray(cnt, pv);
            for (ULONG i = 0; i < cnt; i++) p_PropVariantClear(&cp[i]);
        }
        snprintf(v, vn, "pread:%u:%lu:%08lX:%08X:%d:%08lX", S3.psf, (unsigned long)cnt, H(hr), h, h == hc, H(h2));
    } else if (op == 7) {
        hr = VCALL(ps, 5, PFN_PsDel)(ps, cnt, sp);
        snprintf(v, vn, "pdel:%u:%lu:%08lX", S3.psf, (unsigned long)cnt, H(hr));
    } else if (op == 8) {
        static const DWORD kCf[3] = { 0, 1 /* STGC_OVERWRITE */, 0x80 };
        hr = VCALL(ps, 9, PFN_D)(ps, kCf[c % 3]);
        h2 = VCALL(S3.stg, 9, PFN_D)(S3.stg, 0);
        snprintf(v, vn, "pcommit:%u:%u:%08lX:%08lX", S3.psf, c % 3, H(hr), H(h2));
    } else if (op == 9) {
        void *en = NULL;
        hr = VCALL(ps, 11, PFN_PsEnum)(ps, &en);
        uint32_t h = 2166136261u, n = 0;
        while (en && n < 40) {
            STATPROPSTG st;
            ULONG got = 0;
            memset(&st, 0, sizeof(st));
            if (VCALL(en, 3, PFN_EnNext)(en, 1, &st, &got) != S_OK || got != 1) break;
            h = fnv_acc(h, &st.propid, 4);
            h = fnv_acc(h, &st.vt, 2);
            if (st.lpwstrName) { h = fnv_acc(h, st.lpwstrName, wcslen(st.lpwstrName) * 2); p_CoTaskMemFree(st.lpwstrName); }
            n++;
        }
        com_rel(en);
        snprintf(v, vn, "penum:%u:%08lX:%u:%08X", S3.psf, H(hr), n, h);
    } else {
        /* Times and dwOSVersion are never logged. */
        STATPROPSETSTG st;
        memset(&st, 0, sizeof(st));
        hr = VCALL(ps, 14, PFN_PsStat)(ps, &st);
        snprintf(v, vn, "pstat:%u:%08lX:%08X:%08X:%lX", S3.psf, H(hr), fnv(&st.fmtid, 16), fnv(&st.clsid, 16),
                 (unsigned long)st.grfFlags);
    }
}

static void fuzz_ole_propstg(void)
{
    const uint64_t seed = 0x4F4C4550524F5053ULL;
    HMODULE m = LoadLibraryA("ole32.dll");
    LOAD(m, StgCreateStorageEx); LOAD(m, StgOpenStorageEx); LOAD(m, PropVariantCopy); LOAD(m, PropVariantClear);
    LOAD(m, FreePropVariantArray); LOAD(m, CoInitializeEx); LOAD(m, CoUninitialize); LOAD(m, CoTaskMemFree);
    int ok = p_StgCreateStorageEx && p_StgOpenStorageEx && p_PropVariantCopy && p_PropVariantClear && p_FreePropVariantArray &&
             p_CoInitializeEx && p_CoUninitialize && p_CoTaskMemFree;
    memset(&S3, 0, sizeof(S3));
    tmp_path(S3.path, MAX_PATH + 40, L"props.stg");
    HRESULT ci = ok ? p_CoInitializeEx(NULL, 0x2 /* COINIT_APARTMENTTHREADED */) : E_FAIL;

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.ole_propstg.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), re = rng_u32(3);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        ole_step(op == 0 && re ? 4 : op, a, b, c, v, sizeof(v)); /* reopen less often */
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) stg_release();
    DeleteFileW(S3.path);
    if (SUCCEEDED(ci)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 4: gdi32 world transforms, mapping modes, regions, clipping (200 steps)
 * ========================================================================= */
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL (WINAPI *p_DeleteDC)(HDC);
static HBITMAP (WINAPI *p_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static int (WINAPI *p_SetGraphicsMode)(HDC, int);
static int (WINAPI *p_GetGraphicsMode)(HDC);
static BOOL (WINAPI *p_SetWorldTransform)(HDC, const XFORM *);
static BOOL (WINAPI *p_GetWorldTransform)(HDC, XFORM *);
static BOOL (WINAPI *p_ModifyWorldTransform)(HDC, const XFORM *, DWORD);
static BOOL (WINAPI *p_CombineTransform)(XFORM *, const XFORM *, const XFORM *);
static BOOL (WINAPI *p_LPtoDP)(HDC, POINT *, int);
static BOOL (WINAPI *p_DPtoLP)(HDC, POINT *, int);
static int (WINAPI *p_SetMapMode)(HDC, int);
static BOOL (WINAPI *p_SetWindowExtEx)(HDC, int, int, SIZE *);
static BOOL (WINAPI *p_SetViewportExtEx)(HDC, int, int, SIZE *);
static BOOL (WINAPI *p_SetWindowOrgEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_SetViewportOrgEx)(HDC, int, int, POINT *);
static HRGN (WINAPI *p_CreateRectRgn)(int, int, int, int);
static int (WINAPI *p_CombineRgn)(HRGN, HRGN, HRGN, int);
static int (WINAPI *p_OffsetRgn)(HRGN, int, int);
static BOOL (WINAPI *p_PtInRegion)(HRGN, int, int);
static BOOL (WINAPI *p_RectInRegion)(HRGN, const RECT *);
static BOOL (WINAPI *p_EqualRgn)(HRGN, HRGN);
static DWORD (WINAPI *p_GetRegionData)(HRGN, DWORD, RGNDATA *);
static int (WINAPI *p_GetRgnBox)(HRGN, RECT *);
static int (WINAPI *p_SelectClipRgn)(HDC, HRGN);
static int (WINAPI *p_GetClipBox)(HDC, RECT *);
static int (WINAPI *p_GetClipRgn)(HDC, HRGN);

/* Dyadic entries only: every product and sum is exact in float. Two are singular. */
static const XFORM kXf[11] = {
    { 1, 0, 0, 1, 0, 0 }, { 2, 0, 0, 2, 3, -4 }, { 0.5f, 0, 0, 0.5f, 0.5f, 0 }, { 0, 1, -1, 0, 8, 0 },
    { -1, 0, 0, 1, 16, 0 }, { 1, 0.5f, 0, 1, 0, 0 }, { 3, 0, 0, -2, 1.5f, 2.5f }, { 0, 0, 0, 0, 0, 0 },
    { 1, 2, 2, 4, 0, 0 }, { 1000, 0, 0, 1000, 0, 0 }, { -0.5f, 0, 0, -0.25f, 0, 0 } };

static struct {
    HDC dc;
    HBITMAP bm, old;
    HRGN rg[3], tmp;
} S4;

/* Non-finite values print as "nf": MSVC and MinGW spell inf/nan differently. */
static int xf_finite(const XFORM *x)
{
    const FLOAT f[6] = { x->eM11, x->eM12, x->eM21, x->eM22, x->eDx, x->eDy };
    for (int i = 0; i < 6; i++) if (!(f[i] - f[i] == 0)) return 0;
    return 1;
}

static void xf_fmt(char *o, size_t n, const XFORM *x)
{
    if (!xf_finite(x)) { snprintf(o, n, "nf"); return; }
    snprintf(o, n, "%g,%g,%g,%g,%g,%g", (double)x->eM11, (double)x->eM12, (double)x->eM21, (double)x->eM22,
             (double)x->eDx, (double)x->eDy);
}

static void xf_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    char xs[96];
    XFORM x;
    BOOL r;
    if (op == 0) {
        static const int kGm[4] = { GM_ADVANCED, GM_COMPATIBLE, 3, 0 };
        int r1 = p_SetGraphicsMode(S4.dc, kGm[a % 4]);
        snprintf(v, vn, "gmode:%d:%d:%d", kGm[a % 4], r1, p_GetGraphicsMode(S4.dc));
        return;
    }
    if (op == 1) {
        r = p_SetWorldTransform(S4.dc, &kXf[a % 11]);
    } else if (op == 2) {
        static const DWORD kMw[5] = { MWT_IDENTITY, MWT_LEFTMULTIPLY, MWT_RIGHTMULTIPLY, 4, 0 };
        r = p_ModifyWorldTransform(S4.dc, b % 9 ? &kXf[a % 11] : NULL, kMw[c % 5]);
    } else {
        XFORM out;
        memset(&out, 0, sizeof(out));
        r = p_CombineTransform(&out, &kXf[a % 11], &kXf[b % 11]);
        xf_fmt(xs, sizeof(xs), &out);
        snprintf(v, vn, "xcombine:%u:%u:%d:%s", a % 11, b % 11, r, r ? xs : "-");
        return;
    }
    memset(&x, 0, sizeof(x));
    BOOL g = p_GetWorldTransform(S4.dc, &x);
    xf_fmt(xs, sizeof(xs), &x);
    snprintf(v, vn, "%s:%u:%u:%u:%d:%d:%s", op == 1 ? "setxf" : "modxf", a % 11, b % 9 != 0, c % 5, r, g, xs);
}

static void map_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    /* Only MM_TEXT / MM_ANISOTROPIC: the metric and isotropic modes depend on the display's physical size. */
    static const int kExt[6] = { 1, 2, -2, 3, 10, 0 };
    BOOL r;
    if (op == 4) {
        static const int kMm[4] = { MM_TEXT, MM_ANISOTROPIC, 0, 99 };
        int prev = p_SetMapMode(S4.dc, kMm[a % 4]);
        snprintf(v, vn, "mapmode:%d:%d", kMm[a % 4], prev);
    } else if (op == 5) {
        SIZE old = { -77, -77 };
        int x = kExt[a % 6], y = kExt[b % 6];
        uint32_t w = c % 4;
        if (w == 0) r = p_SetWindowExtEx(S4.dc, x, y, &old);
        else if (w == 1) r = p_SetViewportExtEx(S4.dc, x, y, &old);
        else if (w == 2) r = p_SetWindowOrgEx(S4.dc, x * 3, y, (POINT *)&old);
        else r = p_SetViewportOrgEx(S4.dc, x, y * 5, (POINT *)&old);
        snprintf(v, vn, "ext:%u:%d:%d:%d:%ld:%ld", w, x, y, r, (long)old.cx, (long)old.cy);
    } else {
        POINT pt[4] = { { 0, 0 }, { 1, 1 }, { (LONG)(a % 41) - 20, (LONG)(b % 41) - 20 }, { 7, -3 } };
        int n = 1 + (int)(c % 4);
        r = (c >> 2) % 2 ? p_LPtoDP(S4.dc, pt, n) : p_DPtoLP(S4.dc, pt, n);
        snprintf(v, vn, "%s:%d:%d:%ld,%ld:%ld,%ld:%ld,%ld:%ld,%ld", (c >> 2) % 2 ? "lp2dp" : "dp2lp", n, r, (long)pt[0].x,
                 (long)pt[0].y, (long)pt[1].x, (long)pt[1].y, (long)pt[2].x, (long)pt[2].y, (long)pt[3].x, (long)pt[3].y);
    }
}

static uint32_t rgn_hash(HRGN h, DWORD *sz, int *nrect)
{
    static union { RGNDATA rd; BYTE raw[8192]; } buf;
    *sz = p_GetRegionData(h, 0, NULL);
    *nrect = -1;
    if (!*sz || *sz > sizeof(buf)) return 0;
    memset(&buf, 0, sizeof(buf));
    if (!p_GetRegionData(h, *sz, &buf.rd)) return 1;
    *nrect = (int)buf.rd.rdh.nCount;
    if (buf.rd.rdh.nCount > (sizeof(buf) - sizeof(RGNDATAHEADER)) / sizeof(RECT)) return 2;
    uint32_t x = fnv(&buf.rd.rdh.iType, 4);
    x = fnv_acc(x, &buf.rd.rdh.nCount, 4);
    x = fnv_acc(x, &buf.rd.rdh.rcBound, sizeof(RECT));
    return fnv_acc(x, buf.rd.Buffer, buf.rd.rdh.nCount * sizeof(RECT));
}

static void rgn_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    uint32_t d = a % 3, s1 = b % 3, s2 = c % 3;
    RECT rc;
    if (op == 7) {
        int l = (int)(a % 20) - 4, t = (int)(b % 20) - 4, w = (int)(c % 14) - 2, h = (int)((c >> 4) % 14) - 2;
        HRGN n = p_CreateRectRgn(l, t, l + w, t + h);
        if (n) { if (S4.rg[d]) p_DeleteObject(S4.rg[d]); S4.rg[d] = n; }
        int ty = n ? p_GetRgnBox(n, &rc) : -1;
        snprintf(v, vn, "rect:%u:%d:%d:%d:%d:%d:%ld,%ld,%ld,%ld", d, l, t, w, h, ty, ty > 0 ? (long)rc.left : 0,
                 ty > 0 ? (long)rc.top : 0, ty > 0 ? (long)rc.right : 0, ty > 0 ? (long)rc.bottom : 0);
    } else if (op == 8) {
        static const int kMode[7] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY, 0, 6 };
        int mode = kMode[(c >> 4) % 7];
        int r = p_CombineRgn(S4.rg[d], S4.rg[s1], S4.rg[s2], mode);
        DWORD sz;
        int nr;
        uint32_t h = rgn_hash(S4.rg[d], &sz, &nr);
        snprintf(v, vn, "combine:%u:%u:%u:%d:%d:%d:%08X", d, s1, s2, mode, r, nr, h);
    } else if (op == 9) {
        int dx = (int)(b % 21) - 10, dy = (int)(c % 21) - 10;
        if (c % 17 == 0) dx = 0x7FFFFFF0; /* coordinate overflow */
        int r = p_OffsetRgn(S4.rg[d], dx, dy);
        int ty = p_GetRgnBox(S4.rg[d], &rc);
        snprintf(v, vn, "offset:%u:%d:%d:%d:%d:%ld,%ld,%ld,%ld", d, dx, dy, r, ty, (long)rc.left, (long)rc.top, (long)rc.right,
                 (long)rc.bottom);
    } else if (op == 10) {
        int x = (int)(b % 24) - 4, y = (int)(c % 24) - 4;
        RECT q = { x, y, x + (int)((c >> 5) % 6), y + (int)((b >> 5) % 6) };
        BOOL p = p_PtInRegion(S4.rg[d], x, y), ri = p_RectInRegion(S4.rg[d], &q), eq = p_EqualRgn(S4.rg[d], S4.rg[s1]);
        snprintf(v, vn, "hit:%u:%d:%d:%ld:%ld:%d:%d:%u:%d", d, x, y, (long)(q.right - q.left), (long)(q.bottom - q.top), p, ri,
                 s1, eq);
    } else {
        int r = -2;
        if (b % 3) r = p_SelectClipRgn(S4.dc, b % 3 == 1 ? S4.rg[d] : NULL);
        memset(&rc, 0, sizeof(rc));
        int cb = p_GetClipBox(S4.dc, &rc);
        int gc = p_GetClipRgn(S4.dc, S4.tmp);
        RECT gr = { 0, 0, 0, 0 };
        if (gc == 1) p_GetRgnBox(S4.tmp, &gr);
        snprintf(v, vn, "clip:%u:%u:%d:%d:%ld,%ld,%ld,%ld:%d:%ld,%ld,%ld,%ld", d, b % 3, r, cb, (long)rc.left, (long)rc.top,
                 (long)rc.right, (long)rc.bottom, gc, (long)gr.left, (long)gr.top, (long)gr.right, (long)gr.bottom);
    }
}

static void fuzz_gdi_xform(void)
{
    const uint64_t seed = 0x4744495846524DULL;
    HMODULE g = LoadLibraryA("gdi32.dll");
    LOAD(g, CreateCompatibleDC); LOAD(g, DeleteDC); LOAD(g, CreateDIBSection); LOAD(g, SelectObject); LOAD(g, DeleteObject);
    LOAD(g, SetGraphicsMode); LOAD(g, GetGraphicsMode); LOAD(g, SetWorldTransform); LOAD(g, GetWorldTransform);
    LOAD(g, ModifyWorldTransform); LOAD(g, CombineTransform); LOAD(g, LPtoDP); LOAD(g, DPtoLP); LOAD(g, SetMapMode);
    LOAD(g, SetWindowExtEx); LOAD(g, SetViewportExtEx); LOAD(g, SetWindowOrgEx); LOAD(g, SetViewportOrgEx);
    LOAD(g, CreateRectRgn); LOAD(g, CombineRgn); LOAD(g, OffsetRgn); LOAD(g, PtInRegion); LOAD(g, RectInRegion);
    LOAD(g, EqualRgn); LOAD(g, GetRegionData); LOAD(g, GetRgnBox); LOAD(g, SelectClipRgn); LOAD(g, GetClipBox);
    LOAD(g, GetClipRgn);
    int ok = p_CreateCompatibleDC && p_DeleteDC && p_CreateDIBSection && p_SelectObject && p_DeleteObject && p_SetGraphicsMode &&
             p_GetGraphicsMode && p_SetWorldTransform && p_GetWorldTransform && p_ModifyWorldTransform && p_CombineTransform &&
             p_LPtoDP && p_DPtoLP && p_SetMapMode && p_SetWindowExtEx && p_SetViewportExtEx && p_SetWindowOrgEx &&
             p_SetViewportOrgEx && p_CreateRectRgn && p_CombineRgn && p_OffsetRgn && p_PtInRegion && p_RectInRegion &&
             p_EqualRgn && p_GetRegionData && p_GetRgnBox && p_SelectClipRgn && p_GetClipBox && p_GetClipRgn;
    memset(&S4, 0, sizeof(S4));
    if (ok) {
        S4.dc = p_CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        void *bits = NULL;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 16; bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
        S4.bm = S4.dc ? p_CreateDIBSection(S4.dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0) : NULL;
        if (S4.bm) S4.old = (HBITMAP)p_SelectObject(S4.dc, S4.bm);
        for (int i = 0; i < 3; i++) S4.rg[i] = p_CreateRectRgn(i, i, 4 + 3 * i, 5 + i);
        S4.tmp = p_CreateRectRgn(0, 0, 0, 0);
        if (!S4.dc || !S4.bm || !S4.rg[0] || !S4.rg[1] || !S4.rg[2] || !S4.tmp) ok = 0;
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.gdi_xform.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 3) xf_step(op, a, b, c, v, sizeof(v));
        else if (op <= 6) map_step(op, a, b, c, v, sizeof(v));
        else rgn_step(op, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S4.dc) {
        if (S4.old) p_SelectObject(S4.dc, S4.old);
        p_DeleteDC(S4.dc);
    }
    if (S4.bm) p_DeleteObject(S4.bm);
    for (int i = 0; i < 3; i++) if (S4.rg[i]) p_DeleteObject(S4.rg[i]);
    if (S4.tmp) p_DeleteObject(S4.tmp);
}

/* =========================================================================
 * DOMAIN 5: kernel32 FormatMessage / ordinal compare / LCMapStringEx (200 steps)
 * ========================================================================= */
static int (WINAPI *p_CompareStringOrdinal)(const WCHAR *, int, const WCHAR *, int, BOOL);
static int (WINAPI *p_FindStringOrdinal)(DWORD, const WCHAR *, int, const WCHAR *, int, BOOL);
static int (WINAPI *p_LCMapStringEx)(const WCHAR *, DWORD, const WCHAR *, int, WCHAR *, int, void *, void *, LPARAM);

/* Insert types per index 1..3: s wide string, S narrow string, d number. Unlisted indexes hold L"dflt". A template
 * with inserts has a non-empty type string (so it is never formatted against the NULL va_list). */
static const struct { const WCHAR *fmt; const char *ty; } kFm[18] = {
    { L"plain text", "" }, { L"%1", "s" }, { L"Hello %1, you are %2!d! years", "sd" },
    { L"%1!04x!|%1!d!|%1!u!|%1!X!", "d" }, { L"%1!ls! and %2!hs!", "sS" }, { L"100%% sure%0trailing", "" },
    { L"line1%nline2%r%t%.%!end", "" }, { L"%1!*d!|%3", "dds" }, { L"%1!-8s!|%2!8.3s!|", "ss" },
    { L"%1!c!%2!C!", "dd" }, { L"tail%", "" }, { L"%1!", "s" }, { L"%1!z!", "d" }, { L"%99 %1", "s" }, { L"%100", "s" },
    { L"a very long line that exceeds the width limit of twenty characters for sure", "" },
    { L"%1!#x!|%1!+d!|%1! d!|%1!-5d!.", "d" }, { L"%2 %1 %2", "ss" } };

static void fmt_step(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const WCHAR *const kWs[4] = { L"World", L"", L"\x00E9t\x00E9", L"a much longer insert string value" };
    static const char *const kNs[3] = { "narrow", "", "x" };
    static const int kNum[6] = { 0, 42, -1, 255, 0x7FFFFFFF, 5 };
    static DWORD_PTR args[100];
    uint32_t t = a % 18;
    for (int i = 0; i < 100; i++) args[i] = (DWORD_PTR)L"dflt";
    for (int i = 0; kFm[t].ty[i]; i++) {
        uint32_t r = (b >> (3 * i)) % 6;
        char ty = kFm[t].ty[i];
        if (ty == 's') args[i] = (DWORD_PTR)kWs[r % 4];
        else if (ty == 'S') args[i] = (DWORD_PTR)kNs[r % 3];
        else args[i] = (DWORD_PTR)(LONG_PTR)(i == 0 && t == 7 ? 6 : t == 9 ? 'A' + (int)r : kNum[r]);
    }
    static const DWORD kW[3] = { 0, 20, FORMAT_MESSAGE_MAX_WIDTH_MASK };
    static const DWORD kSz[5] = { 0, 1, 8, 32, 512 };
    DWORD fl = FORMAT_MESSAGE_FROM_STRING | ((c % 11) ? FORMAT_MESSAGE_ARGUMENT_ARRAY : 0) | kW[(c >> 4) % 3];
    if (c % 5 == 0) fl |= FORMAT_MESSAGE_IGNORE_INSERTS;
    int alloc = (c >> 6) % 3 == 0;
    DWORD sz = kSz[(c >> 8) % 5];
    WCHAR buf[512], *ab = NULL;
    wmemset(buf, L'#', 512);
    if (alloc) fl |= FORMAT_MESSAGE_ALLOCATE_BUFFER;
    /* Without ARGUMENT_ARRAY (and without IGNORE_INSERTS) the NULL va_list is only safe for templates with no
     * inserts; for the others the call is skipped and marked. */
    int noarg = !(fl & FORMAT_MESSAGE_ARGUMENT_ARRAY);
    if (noarg && !(fl & FORMAT_MESSAGE_IGNORE_INSERTS) && kFm[t].ty[0]) {
        snprintf(v, vn, "fmt:%u:%lX:skip", t, (unsigned long)fl);
        return;
    }
    SetLastError(GLE_SENTINEL);
    DWORD r = FormatMessageW(fl, kFm[t].fmt, 0, 0, alloc ? (WCHAR *)&ab : buf, sz, noarg ? NULL : (va_list *)args);
    DWORD gle = GetLastError();
    const WCHAR *out = alloc ? ab : buf;
    uint32_t h = r && out && r < 512 ? fnv(out, (size_t)r * 2) : 0;
    if (ab) LocalFree(ab);
    snprintf(v, vn, "fmt:%u:%lX:%u:%lu:%lu:%08X", t, (unsigned long)fl, alloc, (unsigned long)sz, (unsigned long)r,
             r ? 0u : (unsigned)gle);
    (void)h;
    if (r) snprintf(v + strlen(v), vn - strlen(v), ":%08X", h);
}

#define CS_N 20
static const WCHAR *const kCs[CS_N] = {
    L"abc", L"ABC", L"abd", L"ab", L"", L"\x00DF", L"SS", L"\x00C4pfel", L"\x00E4PFEL", L"\x03A3\x03C3\x03C2",
    L"\x03C3\x03A3\x03A3", L"\x0130", L"i", L"\x01C5", L"\x01C4", L"\xFF21", L"\xFF41", L"\xD801\xDC00", L"\xD801\xDC28",
    L"a\0b" };

static int cs_len(uint32_t i, uint32_t sel)
{
    int l = i == CS_N - 1 ? 3 : (int)wcslen(kCs[i]);
    switch (sel % 6) {
    case 0: return i == CS_N - 1 ? 3 : -1;
    case 1: return l;
    case 2: return l > 0 ? l - 1 : 0;
    case 3: return 0;
    case 4: return -2;
    default: return l;
    }
}

static void cmp_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    uint32_t x = a % CS_N, y = b % CS_N;
    int lx = cs_len(x, c), ly = cs_len(y, c >> 3);
    BOOL ic = (c >> 6) % 2;
    SetLastError(GLE_SENTINEL);
    if (op == 1) {
        int r = p_CompareStringOrdinal((c >> 7) % 13 ? kCs[x] : NULL, lx, kCs[y], ly, ic);
        DWORD gle = GetLastError();
        snprintf(v, vn, "cso:%u:%u:%d:%d:%d:%d:%d:%lu", x, y, lx, ly, ic, (c >> 7) % 13 == 0, r, r ? 0ul : (unsigned long)gle);
    } else {
        static const WCHAR *const kSrc[6] = { L"Hello World hello", L"aaaa", L"", L"\x00C4pfel\x00E4", L"xyzXYZ", L"a\0b" };
        static const WCHAR *const kVal[7] = { L"hello", L"o", L"", L"aa", L"WORLD", L"\x00E4", L"zx" };
        static const DWORD kFl[7] = { 0x00400000, 0x00800000, 0x00100000, 0x00200000, 0, 0x00C00000, 1 };
        const WCHAR *src = kSrc[a % 6], *val = kVal[b % 7];
        int ls = a % 6 == 5 ? 3 : (c >> 7) % 3 == 0 ? (int)wcslen(src) : -1;
        int lv = (c >> 9) % 4 == 0 ? (int)wcslen(val) : (c >> 9) % 4 == 1 ? 0 : -1;
        DWORD fl = kFl[c % 7];
        int r = p_FindStringOrdinal(fl, src, ls, val, lv, ic);
        DWORD gle = GetLastError();
        snprintf(v, vn, "fso:%u:%u:%lX:%d:%d:%d:%d:%lu", a % 6, b % 7, (unsigned long)fl, ls, lv, ic, r, (unsigned long)gle);
    }
}

static void lcmap_step(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const WCHAR *const kLoc[4] = { L"en-US", L"", L"tr-TR", L"xx-YY" };
    static const DWORD kFl[12] = { LCMAP_LOWERCASE, LCMAP_UPPERCASE, LCMAP_HALFWIDTH, LCMAP_FULLWIDTH, LCMAP_HIRAGANA,
                                   LCMAP_KATAKANA, LCMAP_LOWERCASE | LCMAP_UPPERCASE,
                                   LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, LCMAP_HALFWIDTH | LCMAP_FULLWIDTH, 0,
                                   LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, LCMAP_KATAKANA | LCMAP_FULLWIDTH };
    static const WCHAR *const kSrc[9] = {
        L"Hello World", L"\xFF28\xFF45\xFF4C\xFF4C\xFF4F", L"\xFF76\xFF9E\xFF8A\xFF9F", L"\x30AB\x30AC\x3042",
        L"stra\u00DFe", L"\x0130stanbul i\x0131", L"\x03A3\x039F\x03A3", L"", L"MiXeD 123 !?" };
    static const int kDst[5] = { 0, 1, 3, 64, 2 };
    uint32_t li = c % 4 == 3 && (c >> 2) % 4 ? 0 : c % 4; /* invalid locale only 1 in 16 */
    const WCHAR *src = kSrc[a % 9];
    int sl = (int)wcslen(src);
    int ls = (b >> 4) % 4 == 0 ? sl : (b >> 4) % 4 == 1 ? 0 : (b >> 4) % 4 == 2 ? sl / 2 : -1;
    int cd = kDst[(c >> 4) % 5];
    WCHAR out[64];
    wmemset(out, L'#', 64);
    SetLastError(GLE_SENTINEL);
    int r = p_LCMapStringEx(kLoc[li], kFl[b % 12], src, ls, cd ? out : NULL, cd, NULL, NULL, 0);
    DWORD gle = GetLastError();
    snprintf(v, vn, "lcmap:%u:%lX:%u:%d:%d:%d:%lu:%08X", li, (unsigned long)kFl[b % 12], a % 9, ls, cd, r,
             r ? 0ul : (unsigned long)gle, r > 0 && cd && r <= 64 ? fnv(out, (size_t)r * 2) : 0);
}

static void fuzz_k32_res_ver(void)
{
    const uint64_t seed = 0x4B33325245535645ULL;
    HMODULE k = GetModuleHandleA("kernel32.dll");
    LOAD(k, CompareStringOrdinal); LOAD(k, FindStringOrdinal); LOAD(k, LCMapStringEx);
    int ok = p_CompareStringOrdinal && p_FindStringOrdinal && p_LCMapStringEx;

    for (int step = 0; step < 200; step++) {
        char k2[40], v[200];
        snprintf(k2, sizeof(k2), "fuzz.k32_res_ver.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(4), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k2, "noapi", "0", "-"); continue; }
        if (op == 0) fmt_step(a, b, c, v, sizeof(v));
        else if (op <= 2) cmp_step(op, a, b, c, v, sizeof(v));
        else lcmap_step(a, b, c, v, sizeof(v));
        emit(k2, v, "0", "-");
        STEP_END(k2)
    }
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
    printf("# sweep74_oracle: 5 stateful Controls/SID-ACL/PropStg/GDI-Xform/FormatMessage-LCMap fuzzers x 200 steps"
           " = 1000 transitions\n");
    fuzz_user_ctrl();
    fuzz_adv_sid_ace();
    fuzz_ole_propstg();
    fuzz_gdi_xform();
    fuzz_k32_res_ver();
    fflush(stdout);
    return 0;
}
