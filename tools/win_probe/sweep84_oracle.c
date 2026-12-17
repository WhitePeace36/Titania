/*
 * sweep84_oracle.c - Sweep Pack 84: User32-Dialog-Clipboard/NTDLL-Rtl-String-Path/Kernel32-ThreadPool-Heap/
 *                    Advapi32-SID-LSA-SCM/OLE32-Storage-PropertySet Fuzzer #50
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.u32_dlg_clip (200 steps): user32 in-memory dialog templates (DLGTEMPLATE + items, failing control class,
 *                                     DS_NOFAILCREATE, empty) via CreateDialogIndirectParamW (carried modeless dialog)
 *                                     and DialogBoxIndirectParamW (EndDialog from WM_INITDIALOG), Get/SetDlgItemInt/
 *                                     Text, CheckDlgButton/CheckRadioButton/IsDlgButtonChecked, SendDlgItemMessageW
 *                                     on a list box, MapDialogRect invariants, GetNextDlgTabItem/GroupItem with
 *                                     disabled controls; clipboard with registered and private formats only plus
 *                                     CF_UNICODETEXT synthesis (emptied at start and end, formats logged as letters)
 *   2. fuzz.nt_rtl_str   (200 steps): ntdll RtlInitUnicodeString(Ex), Up/Downcase, Compare/Equal/Prefix, Append into a
 *                                     carried buffer, UnicodeStringToInteger/IntegerToUnicodeString/CharToInteger,
 *                                     Unicode<->ANSI, UTF8ToUnicodeN/UnicodeToUTF8N, DetermineDosPathNameType_U,
 *                                     GetFullPathName_U and DosPathNameToNtPathName_U on absolute paths only (never the
 *                                     current directory), HashUnicodeString, CopyUnicodeString
 *   3. fuzz.k32_tp_heap  (200 steps): kernel32 thread pool v2 (private pool min/max, work, simple callbacks, waits on
 *                                     pre-signalled or timed-out events, one-shot/periodic/cancelled timers, cleanup
 *                                     groups) with completion awaited on pack events, never on timing; private
 *                                     HEAP_NO_SERIALIZE heaps (no LFH: deterministic placement) with HeapAlloc/ReAlloc
 *                                     (ZERO_MEMORY, REALLOC_IN_PLACE_ONLY), HeapSize/Validate/Compact/Walk/Free/Destroy
 *   4. fuzz.adv_svc_lsa  (200 steps): advapi32 string SIDs, CreateWellKnownSid, Equal(Prefix)Sid, sub-authority counts,
 *                                     LookupAccountSidW/NameW on well-known accounts, read-only LSA policy (open,
 *                                     query classes, LookupNames2/LookupSids, RetrievePrivateData of a missing key),
 *                                     SCM connect/enumerate access with OpenServiceW/QueryServiceStatusEx/
 *                                     QueryServiceConfigW/QueryServiceConfig2W on always-running built-in services and
 *                                     missing names. Machine names/SIDs and PIDs are never logged.
 *   5. fuzz.ole_stg_do   (200 steps): ole32 CreateILockBytesOnHGlobal + StgCreateDocfileOnILockBytes/
 *                                     StgOpenStorageOnILockBytes: nested IStorage/IStream (direct and transacted),
 *                                     Commit/Revert, CopyTo, MoveElementTo, RenameElement, DestroyElement,
 *                                     SetElementTimes, SetClass, EnumElements, Stat, and IPropertySetStorage/
 *                                     IPropertyStorage Create/Open/Delete, WriteMultiple/ReadMultiple/DeleteMultiple/
 *                                     Enum with VT_I4/VT_LPWSTR/VT_FILETIME/VT_BLOB/VT_VECTOR|VT_UI4
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, TIDs, format/atom values, temp paths, element times, the current
 * directory, machine names or SIDs, pixels, DPI or the current time. No step hands an invalid pointer to a carried
 * object (an access violation there can corrupt the heap for later steps).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <propidl.h>
#include <winsvc.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357383453574545ULL;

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

static uint32_t wfnv(const WCHAR *s) { return s ? fnv_acc(2166136261u, s, wcslen(s) * sizeof(WCHAR)) : 0; }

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




/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for tag names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F) ? (char)s[i] : '?';
    o[i] = 0;
}

/* =========================================================================
 * DOMAIN 1: user32 in-memory dialogs and the clipboard with pack-private formats (200 steps)
 * ========================================================================= */
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static HWND (WINAPI *p_CreateDialogIndirectParamW)(HINSTANCE, LPCDLGTEMPLATEW, HWND, DLGPROC, LPARAM);
static INT_PTR (WINAPI *p_DialogBoxIndirectParamW)(HINSTANCE, LPCDLGTEMPLATEW, HWND, DLGPROC, LPARAM);
static BOOL (WINAPI *p_EndDialog)(HWND, INT_PTR);
static HWND (WINAPI *p_GetDlgItem)(HWND, int);
static int (WINAPI *p_GetDlgCtrlID)(HWND);
static BOOL (WINAPI *p_SetDlgItemInt)(HWND, int, UINT, BOOL);
static UINT (WINAPI *p_GetDlgItemInt)(HWND, int, BOOL *, BOOL);
static BOOL (WINAPI *p_SetDlgItemTextW)(HWND, int, LPCWSTR);
static UINT (WINAPI *p_GetDlgItemTextW)(HWND, int, LPWSTR, int);
static BOOL (WINAPI *p_CheckDlgButton)(HWND, int, UINT);
static BOOL (WINAPI *p_CheckRadioButton)(HWND, int, int, int);
static UINT (WINAPI *p_IsDlgButtonChecked)(HWND, int);
static LRESULT (WINAPI *p_SendDlgItemMessageW)(HWND, int, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_MapDialogRect)(HWND, LPRECT);
static HWND (WINAPI *p_GetNextDlgTabItem)(HWND, HWND, BOOL);
static HWND (WINAPI *p_GetNextDlgGroupItem)(HWND, HWND, BOOL);
static BOOL (WINAPI *p_EnableWindow)(HWND, BOOL);
static BOOL (WINAPI *p_OpenClipboard)(HWND);
static BOOL (WINAPI *p_CloseClipboard)(void);
static BOOL (WINAPI *p_EmptyClipboard)(void);
static HANDLE (WINAPI *p_SetClipboardData)(UINT, HANDLE);
static HANDLE (WINAPI *p_GetClipboardData)(UINT);
static BOOL (WINAPI *p_IsClipboardFormatAvailable)(UINT);
static int (WINAPI *p_CountClipboardFormats)(void);
static UINT (WINAPI *p_EnumClipboardFormats)(UINT);
static UINT (WINAPI *p_RegisterClipboardFormatW)(LPCWSTR);
static int (WINAPI *p_GetClipboardFormatNameW)(UINT, LPWSTR, int);
static int (WINAPI *p_GetPriorityClipboardFormat)(UINT *, int);
static HWND (WINAPI *p_GetClipboardOwner)(void);
static HWND (WINAPI *p_GetOpenClipboardWindow)(void);

enum { ID_CHK = 101, ID_TRI, ID_R1, ID_R2, ID_R3, ID_EDIT, ID_LABEL, ID_LIST, ID_PUSH };
static const int kDlgIds[12] = { ID_CHK, ID_TRI, ID_R1, ID_R2, ID_R3, ID_EDIT, ID_LABEL, ID_LIST, ID_PUSH, 0, -1, 999 };

static struct {
    HWND owner, dlg;
    UINT fmt[2];      /* registered formats: values are session-specific and never logged */
    int clip_open;
    int init_seen, init_param;
    /* filled by the modal dialog procedure during WM_INITDIALOG */
    int m_variant, m_get, m_tr, m_radio, m_end2;
    DWORD m_end2_err;
} S1;

/* DLGTEMPLATE builder: WORD-aligned header, DWORD-aligned items, ordinal classes. */
typedef struct { WORD *p, *cnt; } SW_TPL;
static WORD g_tpl[1024];

static void tpl_str(SW_TPL *t, const WCHAR *s)
{
    size_t n = wcslen(s);
    memcpy(t->p, s, (n + 1) * sizeof(WCHAR));
    t->p += n + 1;
}

static void tpl_begin(SW_TPL *t, DWORD style)
{
    DLGTEMPLATE h;
    memset(g_tpl, 0, sizeof(g_tpl));
    h.style = style | DS_SETFONT;
    h.dwExtendedStyle = 0;
    h.cdit = 0;
    h.x = 10; h.y = 10; h.cx = 200; h.cy = 140;
    memcpy(g_tpl, &h, sizeof(h));
    t->cnt = (WORD *)((BYTE *)g_tpl + offsetof(DLGTEMPLATE, cdit));
    t->p = (WORD *)((BYTE *)g_tpl + sizeof(DLGTEMPLATE));
    *t->p++ = 0; /* no menu */
    *t->p++ = 0; /* default class */
    tpl_str(t, L"SW84 Dialog");
    *t->p++ = 8; /* point size */
    tpl_str(t, L"MS Shell Dlg");
}

/* cls: ordinal class (0x80 Button .. 0x85 ComboBox) or 0 with a class name. */
static void tpl_item(SW_TPL *t, DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls, const WCHAR *name,
                     const WCHAR *text)
{
    DLGITEMTEMPLATE it;
    t->p = (WORD *)(((ULONG_PTR)t->p + 3) & ~(ULONG_PTR)3);
    it.style = style | WS_CHILD | WS_VISIBLE;
    it.dwExtendedStyle = 0;
    it.x = x; it.y = y; it.cx = cx; it.cy = cy;
    it.id = id;
    memcpy(t->p, &it, sizeof(it));
    t->p = (WORD *)((BYTE *)t->p + sizeof(it));
    if (cls) { *t->p++ = 0xFFFF; *t->p++ = cls; }
    else tpl_str(t, name);
    tpl_str(t, text);
    *t->p++ = 0; /* no creation data */
    (*t->cnt)++;
}

/* variant 0: full dialog, 1: + control of a missing class, 2: as 1 with DS_NOFAILCREATE, 3: no items */
static const DLGTEMPLATE *tpl_build(int variant)
{
    SW_TPL t;
    tpl_begin(&t, WS_POPUP | WS_CAPTION | DS_MODALFRAME | (variant == 2 ? DS_NOFAILCREATE : 0));
    if (variant == 3) return (const DLGTEMPLATE *)g_tpl;
    tpl_item(&t, BS_AUTOCHECKBOX | WS_TABSTOP | WS_GROUP, 5, 5, 60, 10, ID_CHK, 0x80, NULL, L"Check");
    tpl_item(&t, BS_AUTO3STATE | WS_TABSTOP, 5, 18, 60, 10, ID_TRI, 0x80, NULL, L"Tri");
    tpl_item(&t, BS_AUTORADIOBUTTON | WS_TABSTOP | WS_GROUP, 5, 31, 60, 10, ID_R1, 0x80, NULL, L"R1");
    tpl_item(&t, BS_AUTORADIOBUTTON, 5, 44, 60, 10, ID_R2, 0x80, NULL, L"R2");
    tpl_item(&t, BS_AUTORADIOBUTTON, 5, 57, 60, 10, ID_R3, 0x80, NULL, L"R3");
    tpl_item(&t, ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP | WS_GROUP, 80, 5, 60, 12, ID_EDIT, 0x81, NULL, L"");
    tpl_item(&t, SS_LEFT, 80, 20, 60, 10, ID_LABEL, 0x82, NULL, L"Label");
    tpl_item(&t, LBS_NOTIFY | WS_VSCROLL | WS_BORDER | WS_TABSTOP, 80, 33, 60, 40, ID_LIST, 0x83, NULL, L"");
    tpl_item(&t, BS_PUSHBUTTON | WS_TABSTOP | WS_GROUP, 80, 80, 50, 14, ID_PUSH, 0x80, NULL, L"OK");
    if (variant == 1 || variant == 2) tpl_item(&t, WS_TABSTOP, 5, 80, 40, 12, 110, 0, L"SW84NoSuchClass", L"x");
    return (const DLGTEMPLATE *)g_tpl;
}

static INT_PTR CALLBACK modeless_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp;
    if (msg == WM_INITDIALOG) { S1.init_seen++; S1.init_param = (int)lp; }
    return FALSE; /* no focus changes */
}

static INT_PTR CALLBACK modal_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg != WM_INITDIALOG) return FALSE;
    S1.m_variant = (int)lp;
    p_SetDlgItemInt(h, ID_EDIT, (UINT)(lp * 7 - 20), TRUE);
    S1.m_get = (int)p_GetDlgItemInt(h, ID_EDIT, &S1.m_tr, TRUE);
    p_CheckRadioButton(h, ID_R1, ID_R3, ID_R1 + (int)(lp % 3));
    S1.m_radio = (int)(p_IsDlgButtonChecked(h, ID_R1) | p_IsDlgButtonChecked(h, ID_R2) << 1 | p_IsDlgButtonChecked(h, ID_R3) << 2);
    p_EndDialog(h, 0x1000 + lp);
    if (lp & 4) {
        /* a second EndDialog: the row shows which result DialogBox returns */
        SetLastError(0);
        S1.m_end2 = p_EndDialog(h, 0x2000);
        S1.m_end2_err = GetLastError();
    }
    return FALSE;
}

static int dlg_id(HWND h) { return h ? p_GetDlgCtrlID(h) : 0; }

/* The clipboard can be held for a moment by another process (clipboard history): retry, never log the retries. */
static BOOL clip_open(HWND h)
{
    for (int i = 0; i < 200; i++) {
        if (p_OpenClipboard(h)) return TRUE;
        if (GetLastError() != ERROR_ACCESS_DENIED) return FALSE;
        Sleep(5);
    }
    return FALSE;
}

static char fmt_letter(UINT f)
{
    return f == S1.fmt[0] ? 'A' : f == S1.fmt[1] ? 'B' : f == CF_PRIVATEFIRST + 3 ? 'P' : f == CF_UNICODETEXT ? 'U'
         : f == CF_TEXT ? 'T' : f == CF_OEMTEXT ? 'O' : f == CF_LOCALE ? 'L' : '?';
}

static UINT fmt_pick(uint32_t k)
{
    return k == 0 ? S1.fmt[0] : k == 1 ? S1.fmt[1] : k == 2 ? (UINT)(CF_PRIVATEFIRST + 3) : CF_UNICODETEXT;
}

static void dlg_checks(char *o, size_t on)
{
    snprintf(o, on, "ck%u%u%u%u%u", p_IsDlgButtonChecked(S1.dlg, ID_CHK), p_IsDlgButtonChecked(S1.dlg, ID_TRI),
             p_IsDlgButtonChecked(S1.dlg, ID_R1), p_IsDlgButtonChecked(S1.dlg, ID_R2), p_IsDlgButtonChecked(S1.dlg, ID_R3));
}

static void dc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR wb[64];
    char ab[40], ck[24];
    HWND dlg = S1.dlg;
    int id = kDlgIds[a % 12];
    int re = 0;
    if (!dlg && op <= 9) {
        /* a failed re-create (op 11) left no dialog: bring the default one back so the step still tests something */
        S1.dlg = dlg = p_CreateDialogIndirectParamW(GetModuleHandleW(NULL), tpl_build(0), S1.owner, modeless_proc, 7);
        if (!dlg) { snprintf(v, vn, "dlg:none"); return; }
        re = 1;
    }
    if (op == 0 || op == 1) {
        static const WCHAR *const kTxt[8] = { L"123", L"-45", L" 7", L"12abc", L"4294967296", L"", L"-0", L"+5" };
        static const UINT kVal[5] = { 0, 42, (UINT)-17, 0x7FFFFFFF, 0x80000000u };
        int sid = (b & 3) ? ID_EDIT : id;
        BOOL sr, tr = -1;
        SetLastError(0);
        if (op == 0) sr = p_SetDlgItemInt(dlg, sid, kVal[c % 5], (BOOL)(c & 8));
        else sr = p_SetDlgItemTextW(dlg, sid, kTxt[c % 8]);
        DWORD se = GetLastError();
        SetLastError(0);
        UINT g = p_GetDlgItemInt(dlg, sid, (d & 2) ? &tr : NULL, (BOOL)(d & 1));
        DWORD ge = GetLastError();
        wb[0] = 0;
        UINT n = p_GetDlgItemTextW(dlg, sid, wb, 64);
        wb[63] = 0;
        w2a(wb, 63, ab, sizeof(ab));
        snprintf(v, vn, "%s:%d,v%lu,s%lu:%d:%lu|get:s%lu:%lu,tr%d:%lu|txt%lu:%s", op == 0 ? "setint" : "settxt", sid, H(c % 8),
                 H((c >> 3) & 1), sr, H(sr ? 0 : se), H(d & 1), H(g), tr, H(g || tr == TRUE ? 0 : ge), H(n), ab);
    } else if (op == 2) {
        UINT st = (UINT)(c % 4); /* BST_UNCHECKED/CHECKED/INDETERMINATE and 3 */
        SetLastError(0);
        BOOL r = p_CheckDlgButton(dlg, id, st);
        DWORD e = GetLastError();
        dlg_checks(ck, sizeof(ck));
        snprintf(v, vn, "check:%d,%lu:%d:%lu:%s", id, H(st), r, H(r ? 0 : e), ck);
    } else if (op == 3) {
        static const int kRng[4][3] = { { ID_R1, ID_R3, ID_R2 }, { ID_R3, ID_R1, ID_R2 }, { ID_R1, ID_R2, ID_R3 },
                                        { ID_CHK, ID_R3, ID_TRI } };
        const int *rg = kRng[c % 4];
        SetLastError(0);
        BOOL r = p_CheckRadioButton(dlg, rg[0], rg[1], rg[2]);
        DWORD e = GetLastError();
        dlg_checks(ck, sizeof(ck));
        snprintf(v, vn, "radio:%lu:%d:%lu:%s", H(c % 4), r, H(r ? 0 : e), ck);
    } else if (op == 4) {
        SetLastError(0);
        HWND h = p_GetDlgItem(dlg, id);
        DWORD e = GetLastError();
        snprintf(v, vn, "item:%d:%d:%lu:id%d", id, h != NULL, H(h ? 0 : e), dlg_id(h));
    } else if (op == 5) {
        static const WCHAR *const kLb[4] = { L"beta", L"Alpha", L"", L"alpha" };
        uint32_t k = b % 5;
        long r;
        if (k == 0) {
            if ((long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_GETCOUNT, 0, 0) > 30)
                p_SendDlgItemMessageW(dlg, ID_LIST, LB_RESETCONTENT, 0, 0);
            r = (long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_ADDSTRING, 0, (LPARAM)kLb[c % 4]);
        } else if (k == 1) r = (long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)kLb[c % 4]);
        else if (k == 2) r = (long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_DELETESTRING, (WPARAM)(c % 6), 0);
        else if (k == 3) r = (long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_SETCURSEL, (WPARAM)((int)(c % 6) - 1), 0);
        else r = (long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_GETTEXTLEN, (WPARAM)(c % 6), 0);
        snprintf(v, vn, "lb:%lu,%lu:%ld:cnt%ld,sel%ld|to%d:%ld", H(k), H(c % 6), r,
                 (long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_GETCOUNT, 0, 0),
                 (long)p_SendDlgItemMessageW(dlg, ID_LIST, LB_GETCURSEL, 0, 0), id,
                 (long)p_SendDlgItemMessageW(dlg, id, WM_GETTEXTLENGTH, 0, 0));
    } else if (op == 6) {
        /* base units depend on the font and DPI: only exact-scaling invariants are logged */
        RECT r1 = { 0, 0, 4, 8 }, r2 = { 0, 0, 8, 16 }, r0 = { 0, 0, 0, 0 };
        HWND h = (b & 1) ? dlg : S1.owner;
        SetLastError(0);
        BOOL o1 = p_MapDialogRect(h, &r1);
        DWORD e = GetLastError();
        BOOL o2 = p_MapDialogRect(h, &r2), o0 = p_MapDialogRect(h, &r0);
        snprintf(v, vn, "map:%s:%d:%lu:%d,%d:pos%d,dbl%d,zero%d", (b & 1) ? "dlg" : "owner", o1, H(o1 ? 0 : e), o2, o0,
                 r1.right > 0 && r1.bottom > 0, r2.right == 2 * r1.right && r2.bottom == 2 * r1.bottom,
                 r0.right == 0 && r0.bottom == 0);
    } else if (op == 7 || op == 8) {
        HWND from = (c & 3) == 0 ? NULL : p_GetDlgItem(dlg, kDlgIds[c % 9]);
        BOOL prev = (BOOL)(d & 1);
        HWND r = op == 7 ? p_GetNextDlgTabItem(dlg, from, prev) : p_GetNextDlgGroupItem(dlg, from, prev);
        snprintf(v, vn, "%s:from%d,p%d:id%d", op == 7 ? "nexttab" : "nextgrp", dlg_id(from), prev, dlg_id(r));
    } else if (op == 9) {
        HWND h = p_GetDlgItem(dlg, kDlgIds[c % 9]);
        BOOL was = h ? p_EnableWindow(h, (BOOL)(d & 1)) : -1;
        HWND t = p_GetNextDlgTabItem(dlg, NULL, FALSE);
        snprintf(v, vn, "enable:%d,%lu:was_disabled%d:first%d", dlg_id(h), H(d & 1), was, dlg_id(t));
    } else if (op == 10) {
        int var = (int)(b % 4), param = (int)(c % 8);
        S1.m_variant = S1.m_get = S1.m_tr = S1.m_radio = S1.m_end2 = -5;
        S1.m_end2_err = 0;
        SetLastError(0);
        INT_PTR r = p_DialogBoxIndirectParamW(GetModuleHandleW(NULL), tpl_build(var), (d & 1) ? S1.owner : NULL, modal_proc,
                                              (LPARAM)param);
        DWORD e = GetLastError();
        snprintf(v, vn, "modal:v%d,p%d,o%lu:%lX:%lu|init%d:get%d,tr%d,radio%d|end2:%d,%lu", var, param, H(d & 1),
                 H((unsigned long)r), H(r == -1 || r == 0 ? e : 0), S1.m_variant, S1.m_get, S1.m_tr, S1.m_radio, S1.m_end2,
                 H(S1.m_end2_err));
    } else if (op == 11) {
        int var = (int)(b % 4), n = 0;
        if (S1.dlg) { p_DestroyWindow(S1.dlg); S1.dlg = NULL; }
        S1.init_seen = 0;
        S1.init_param = -1;
        SetLastError(0);
        S1.dlg = p_CreateDialogIndirectParamW(GetModuleHandleW(NULL), tpl_build(var), S1.owner, modeless_proc, (LPARAM)(c % 50));
        DWORD e = GetLastError();
        for (int i = 0; S1.dlg && i < 12; i++) n += p_GetDlgItem(S1.dlg, kDlgIds[i]) != NULL;
        n += S1.dlg && p_GetDlgItem(S1.dlg, 110) != NULL;
        snprintf(v, vn, "modeless:v%d:%d:%lu:init%d,p%d,items%d", var, S1.dlg != NULL, H(S1.dlg ? 0 : e), S1.init_seen,
                 S1.init_param, n);
    } else if (op == 12) {
        static const char kData[4][12] = { "alpha", "", "SW84 data!", "\x01\x02\x03" };
        uint32_t k = b % 4, dk = c % 4, own = (d & 3) != 0;
        UINT f = fmt_pick(k);
        BOOL o = clip_open(own ? S1.owner : NULL);
        BOOL em = (d & 4) ? -1 : p_EmptyClipboard();
        SIZE_T sz = k == 3 ? (strlen(kData[dk]) + 1) * sizeof(WCHAR) : strlen(kData[dk]) + 1;
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sz);
        if (g) {
            BYTE *p = (BYTE *)GlobalLock(g);
            if (p) {
                if (k == 3) for (size_t i = 0; i <= strlen(kData[dk]); i++) ((WCHAR *)p)[i] = (WCHAR)(BYTE)kData[dk][i];
                else memcpy(p, kData[dk], sz);
                GlobalUnlock(g);
            }
        }
        SetLastError(0);
        HANDLE r = g ? p_SetClipboardData(f, g) : NULL;
        DWORD e = GetLastError();
        if (!r && g) GlobalFree(g); /* on failure the data stays ours */
        int cnt = p_CountClipboardFormats();
        BOOL cl = o ? p_CloseClipboard() : -1;
        snprintf(v, vn, "clip:set:%c,d%lu,own%lu:open%d,empty%d:%d:%lu:cnt%d,close%d", fmt_letter(f), H(dk), H(own), o, em, r != NULL,
                 H(r ? 0 : e), cnt, cl);
    } else if (op == 13) {
        uint32_t k = (b % 6), own = c & 1;
        UINT f = k < 4 ? fmt_pick(k) : k == 4 ? CF_TEXT : CF_OEMTEXT;
        BOOL av = p_IsClipboardFormatAvailable(f);
        BOOL o = clip_open(own ? S1.owner : NULL);
        SetLastError(0);
        HANDLE h = p_GetClipboardData(f);
        DWORD e = GetLastError();
        SIZE_T sz = h ? GlobalSize(h) : 0;
        uint32_t hs = 0;
        if (h && sz) {
            const BYTE *p = (const BYTE *)GlobalLock(h);
            if (p) { hs = fnv_acc(2166136261u, p, sz < 64 ? sz : 64); GlobalUnlock(h); }
        }
        HWND ow = p_GetClipboardOwner(), ocw = p_GetOpenClipboardWindow();
        BOOL cl = o ? p_CloseClipboard() : -1;
        /* synthesized text sizes are exact; the hash covers at most the first 64 bytes */
        snprintf(v, vn, "clip:get:%c,own%lu:avail%d,open%d:%d:%lu:sz%lu,h%08lX|owner%s,ocw%s,close%d", fmt_letter(f), H(own), av, o,
                 h != NULL, H(h ? 0 : e), H(sz), H(hs), ow == S1.owner ? "us" : ow ? "other" : "none",
                 ocw == S1.owner ? "us" : ocw ? "other" : "none", cl);
    } else if (op == 14) {
        char seq[24];
        int n = 0;
        UINT f = 0, pri[3];
        BOOL o = clip_open(S1.owner);
        SetLastError(0);
        while (o && n < 20 && (f = p_EnumClipboardFormats(f)) != 0) seq[n++] = fmt_letter(f);
        DWORD e = GetLastError();
        seq[n] = 0;
        pri[0] = fmt_pick(c % 4);
        pri[1] = fmt_pick((c >> 2) % 4);
        pri[2] = CF_TEXT;
        int pr = p_GetPriorityClipboardFormat(pri, 1 + (int)(d % 3));
        int cnt = p_CountClipboardFormats();
        BOOL cl = o ? p_CloseClipboard() : -1;
        snprintf(v, vn, "clip:enum:open%d:%s:%lu:cnt%d|pri%c%c,n%lu:%c,close%d", o, n ? seq : "-", H(e), cnt, fmt_letter(pri[0]),
                 fmt_letter(pri[1]), H(1 + d % 3), pr == -1 ? '-' : pr == 0 ? '0' : fmt_letter((UINT)pr), cl);
    } else {
        uint32_t k = b % 6;
        if (k <= 2) {
            static const WCHAR *const kNm[3] = { L"SW84.Clip.Alpha", L"sw84.clip.alpha", L"" };
            SetLastError(0);
            UINT f = p_RegisterClipboardFormatW(kNm[k]);
            DWORD e = GetLastError();
            wb[0] = 0;
            int n = f ? p_GetClipboardFormatNameW(f, wb, (c & 1) ? 64 : 5) : 0;
            wb[63] = 0;
            w2a(wb, 63, ab, sizeof(ab));
            snprintf(v, vn, "clip:reg%lu:%d:%lu:sameA%d,range%d|name%d:%s", H(k), f != 0, H(f ? 0 : e), f == S1.fmt[0],
                     f >= 0xC000, n, ab);
        } else if (k == 3) {
            UINT f = (c & 1) ? CF_TEXT : (UINT)(CF_PRIVATEFIRST + 3);
            SetLastError(0);
            int n = p_GetClipboardFormatNameW(f, wb, 64);
            snprintf(v, vn, "clip:predef:%c:%d:%lu", fmt_letter(f), n, H(n ? 0 : GetLastError()));
        } else {
            /* misuse without an open clipboard (another process may hold it for a moment: not logged) */
            SetLastError(0);
            BOOL em = p_EmptyClipboard();
            DWORD e1 = GetLastError();
            SetLastError(0);
            HANDLE r = k == 4 ? p_SetClipboardData(S1.fmt[1], NULL) : p_GetClipboardData(S1.fmt[0]);
            DWORD e2 = GetLastError();
            SetLastError(0);
            BOOL cl = p_CloseClipboard();
            DWORD e3 = GetLastError();
            snprintf(v, vn, "clip:closed%lu:empty%d,%lu:%s%d,%lu:close%d,%lu", H(k), em, H(em ? 0 : e1),
                     k == 4 ? "set" : "get", r != NULL, H(r ? 0 : e2), cl, H(cl ? 0 : e3));
        }
    }
    if (re && vn > 4) {
        size_t n = strlen(v);
        if (n + 4 >= vn) n = vn - 5;
        memmove(v + 3, v, n + 1);
        memcpy(v, "re:", 3);
        v[n + 3] = 0;
    }
}

static void clip_reset(void)
{
    if (clip_open(S1.owner)) { p_EmptyClipboard(); p_CloseClipboard(); }
}

static void fuzz_u32_dlg_clip(void)
{
    const uint64_t seed = 0x8401D1A6C11B0001ULL;
    HMODULE u = LoadLibraryA("user32.dll");
    LOAD(u, CreateWindowExW); LOAD(u, DestroyWindow); LOAD(u, CreateDialogIndirectParamW); LOAD(u, DialogBoxIndirectParamW);
    LOAD(u, EndDialog); LOAD(u, GetDlgItem); LOAD(u, GetDlgCtrlID); LOAD(u, SetDlgItemInt); LOAD(u, GetDlgItemInt);
    LOAD(u, SetDlgItemTextW); LOAD(u, GetDlgItemTextW); LOAD(u, CheckDlgButton); LOAD(u, CheckRadioButton);
    LOAD(u, IsDlgButtonChecked); LOAD(u, SendDlgItemMessageW); LOAD(u, MapDialogRect); LOAD(u, GetNextDlgTabItem);
    LOAD(u, GetNextDlgGroupItem); LOAD(u, EnableWindow); LOAD(u, OpenClipboard); LOAD(u, CloseClipboard);
    LOAD(u, EmptyClipboard); LOAD(u, SetClipboardData); LOAD(u, GetClipboardData); LOAD(u, IsClipboardFormatAvailable);
    LOAD(u, CountClipboardFormats); LOAD(u, EnumClipboardFormats); LOAD(u, RegisterClipboardFormatW);
    LOAD(u, GetClipboardFormatNameW); LOAD(u, GetPriorityClipboardFormat); LOAD(u, GetClipboardOwner);
    LOAD(u, GetOpenClipboardWindow);
    int ok = p_CreateWindowExW && p_DestroyWindow && p_CreateDialogIndirectParamW && p_DialogBoxIndirectParamW && p_EndDialog &&
             p_GetDlgItem && p_GetDlgCtrlID && p_SetDlgItemInt && p_GetDlgItemInt && p_SetDlgItemTextW && p_GetDlgItemTextW &&
             p_CheckDlgButton && p_CheckRadioButton && p_IsDlgButtonChecked && p_SendDlgItemMessageW && p_MapDialogRect &&
             p_GetNextDlgTabItem && p_GetNextDlgGroupItem && p_EnableWindow && p_OpenClipboard && p_CloseClipboard &&
             p_EmptyClipboard && p_SetClipboardData && p_GetClipboardData && p_IsClipboardFormatAvailable &&
             p_CountClipboardFormats && p_EnumClipboardFormats && p_RegisterClipboardFormatW && p_GetClipboardFormatNameW &&
             p_GetPriorityClipboardFormat && p_GetClipboardOwner && p_GetOpenClipboardWindow;
    memset(&S1, 0, sizeof(S1));
    if (ok) {
        S1.owner = p_CreateWindowExW(0, L"STATIC", L"sw84", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        S1.fmt[0] = p_RegisterClipboardFormatW(L"SW84.Clip.Alpha");
        S1.fmt[1] = p_RegisterClipboardFormatW(L"SW84.Clip.Beta");
        ok = S1.owner && S1.fmt[0] && S1.fmt[1];
    }
    if (ok) {
        S1.dlg = p_CreateDialogIndirectParamW(GetModuleHandleW(NULL), tpl_build(0), S1.owner, modeless_proc, 7);
        clip_reset(); /* a previous run (or the host) must never show through */
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.u32_dlg_clip.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        dc_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        if (p_GetOpenClipboardWindow() == S1.owner) p_CloseClipboard();
        clip_reset();
    }
    if (S1.dlg) p_DestroyWindow(S1.dlg);
    if (S1.owner) p_DestroyWindow(S1.owner);
}

/* =========================================================================
 * DOMAIN 2: ntdll Rtl unicode/ANSI/UTF-8 strings, integers, DOS path parsing and hashing (200 steps)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } SW_USTR;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } SW_ASTR;

static void (WINAPI *p_RtlInitUnicodeString)(SW_USTR *, const WCHAR *);
static SW_NTSTATUS (WINAPI *p_RtlInitUnicodeStringEx)(SW_USTR *, const WCHAR *);
static void (WINAPI *p_RtlInitAnsiString)(SW_ASTR *, const char *);
static SW_NTSTATUS (WINAPI *p_RtlUpcaseUnicodeString)(SW_USTR *, const SW_USTR *, BOOLEAN);
static SW_NTSTATUS (WINAPI *p_RtlDowncaseUnicodeString)(SW_USTR *, const SW_USTR *, BOOLEAN);
static LONG (WINAPI *p_RtlCompareUnicodeString)(const SW_USTR *, const SW_USTR *, BOOLEAN);
static BOOLEAN (WINAPI *p_RtlEqualUnicodeString)(const SW_USTR *, const SW_USTR *, BOOLEAN);
static BOOLEAN (WINAPI *p_RtlPrefixUnicodeString)(const SW_USTR *, const SW_USTR *, BOOLEAN);
static SW_NTSTATUS (WINAPI *p_RtlAppendUnicodeStringToString)(SW_USTR *, const SW_USTR *);
static SW_NTSTATUS (WINAPI *p_RtlAppendUnicodeToString)(SW_USTR *, const WCHAR *);
static SW_NTSTATUS (WINAPI *p_RtlUnicodeStringToInteger)(const SW_USTR *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_RtlIntegerToUnicodeString)(ULONG, ULONG, SW_USTR *);
static SW_NTSTATUS (WINAPI *p_RtlCharToInteger)(const char *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_RtlUnicodeStringToAnsiString)(SW_ASTR *, const SW_USTR *, BOOLEAN);
static SW_NTSTATUS (WINAPI *p_RtlAnsiStringToUnicodeString)(SW_USTR *, const SW_ASTR *, BOOLEAN);
static void (WINAPI *p_RtlFreeUnicodeString)(SW_USTR *);
static void (WINAPI *p_RtlFreeAnsiString)(SW_ASTR *);
static SW_NTSTATUS (WINAPI *p_RtlUTF8ToUnicodeN)(WCHAR *, ULONG, ULONG *, const char *, ULONG);
static SW_NTSTATUS (WINAPI *p_RtlUnicodeToUTF8N)(char *, ULONG, ULONG *, const WCHAR *, ULONG);
static ULONG (WINAPI *p_RtlDetermineDosPathNameType_U)(const WCHAR *);
static ULONG (WINAPI *p_RtlGetFullPathName_U)(const WCHAR *, ULONG, WCHAR *, WCHAR **);
static BOOLEAN (WINAPI *p_RtlDosPathNameToNtPathName_U)(const WCHAR *, SW_USTR *, WCHAR **, void *);
static SW_NTSTATUS (WINAPI *p_RtlHashUnicodeString)(const SW_USTR *, BOOLEAN, ULONG, ULONG *);
static void (WINAPI *p_RtlCopyUnicodeString)(SW_USTR *, const SW_USTR *);

static const WCHAR *const kRs[12] = {
    L"Hello", L"hello", L"HELLO world", L"", L"Hel", L"\x00DF\x00E4\x0130i\x0131I", L"\x03A3\x03C3\x03C2",
    L"abc\x0000hidden", L"Stra\x00DF" L"e", L"\xD83D\xDE00 smile", L"\xD800 lone", L"z"
};
static const WCHAR *const kRnum[12] = {
    L"123", L"  -45", L"+7", L"0x1F", L"0b101", L"0o17", L"4294967295", L"4294967296", L"12abc", L"", L"-", L"0X1g"
};
static const ULONG kRbase[6] = { 0, 2, 8, 10, 16, 3 };
/* Absolute paths only: relative, rooted and drive-relative forms depend on the current directory. */
static const WCHAR *const kRpath[16] = {
    L"C:\\a\\..\\b\\.\\c", L"C:\\foo\\nul", L"C:\\foo\\con.txt", L"C:\\a\\b. . ", L"\\\\server\\share\\dir\\..\\f",
    L"\\\\server", L"\\\\?\\C:\\x\\..\\y", L"\\\\.\\COM1", L"C:/fwd/slash//x", L"\\\\.\\pipe\\sw84",
    L"\\\\?\\UNC\\srv\\shr\\x", L"C:\\", L"C:\\a\\..\\..\\..", L"\\\\?\\C:\\nt\\.\\x", L"C:\\trail\\", L"\\\\server\\share"
};
static const char *const kRutf8[10] = {
    "plain", "\xC3\xA4\xC3\xB6", "\xE2\x82\xAC", "\xF0\x9F\x98\x80", "\xC3", "\xED\xA0\x80", "\xC0\xAF", "a\xFF" "b",
    "\xE2\x82", "\xF4\x90\x80\x80"
};

static struct { WCHAR buf[40]; SW_USTR dst; } S2;

static void us_init(SW_USTR *u, const WCHAR *s)
{
    p_RtlInitUnicodeString(u, s);
}

/* kRs[7] has an embedded NUL: counted strings see the whole thing. */
static void us_pick(SW_USTR *u, uint32_t k)
{
    us_init(u, kRs[k % 12]);
    if (k % 12 == 7) {
        u->Length = (USHORT)(10 * sizeof(WCHAR));
        u->MaximumLength = (USHORT)(11 * sizeof(WCHAR));
    }
}

static uint32_t us_hash(const SW_USTR *u)
{
    return u->Buffer ? fnv_acc(2166136261u, u->Buffer, u->Length) : 0;
}

static void rtl_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static WCHAR big[40000];
    SW_USTR u1, u2, out;
    WCHAR wb[128];
    char ab[160];
    SW_NTSTATUS st;
    (void)a;
    if (op == 0) {
        uint32_t k = b % 5;
        const WCHAR *s = NULL;
        if (k >= 2) {
            static const size_t kLen[3] = { 32766, 32767, 39000 };
            size_t n = kLen[k - 2];
            wmemset(big, L'w', n);
            big[n] = 0;
            s = big;
        } else if (k == 1) s = kRs[c % 12];
        memset(&u1, 0x5A, sizeof(u1));
        memset(&u2, 0x5A, sizeof(u2));
        p_RtlInitUnicodeString(&u1, s);
        st = p_RtlInitUnicodeStringEx(&u2, s);
        snprintf(v, vn, "init:k%lu:%lu,%lu,buf%d|ex:%08lX:%lu,%lu,buf%d", H(k), H(u1.Length), H(u1.MaximumLength), u1.Buffer == s,
                 H(st), H(u2.Length), H(u2.MaximumLength), u2.Buffer == s);
    } else if (op == 1) {
        int up = (int)(b & 1), alloc = (int)((b >> 1) & 1);
        us_pick(&u1, c);
        out.Buffer = wb;
        out.Length = 0;
        out.MaximumLength = (USHORT)((d & 1) ? sizeof(wb) : 4 * sizeof(WCHAR));
        st = up ? p_RtlUpcaseUnicodeString(&out, &u1, (BOOLEAN)alloc) : p_RtlDowncaseUnicodeString(&out, &u1, (BOOLEAN)alloc);
        snprintf(v, vn, "%s:s%lu,al%d,max%lu:%08lX:len%lu,h%08lX", up ? "upcase" : "downcase", H(c % 12), alloc,
                 H(alloc ? 0 : out.MaximumLength), H(st), H(st >= 0 ? out.Length : 0), H(st >= 0 ? us_hash(&out) : 0));
        if (alloc && st >= 0) p_RtlFreeUnicodeString(&out);
    } else if (op == 2) {
        BOOLEAN ci = (BOOLEAN)(d & 1);
        us_pick(&u1, b);
        us_pick(&u2, c);
        LONG cmp = p_RtlCompareUnicodeString(&u1, &u2, ci);
        snprintf(v, vn, "cmp:%lu,%lu,ci%d:%d:eq%d,pre%d,rpre%d", H(b % 12), H(c % 12), ci, cmp < 0 ? -1 : cmp > 0,
                 p_RtlEqualUnicodeString(&u1, &u2, ci), p_RtlPrefixUnicodeString(&u1, &u2, ci),
                 p_RtlPrefixUnicodeString(&u2, &u1, ci));
    } else if (op == 3) {
        /* carried destination: 40 WCHARs, reset now and then */
        if ((b & 7) == 0) { S2.dst.Length = 0; S2.dst.MaximumLength = (USHORT)((b & 8) ? sizeof(S2.buf) : 10); }
        us_pick(&u1, c);
        st = (d & 1) ? p_RtlAppendUnicodeStringToString(&S2.dst, &u1) : p_RtlAppendUnicodeToString(&S2.dst, kRs[c % 12]);
        snprintf(v, vn, "append:%s,s%lu:%08lX:len%lu/%lu,h%08lX", (d & 1) ? "ustr" : "wstr", H(c % 12), H(st), H(S2.dst.Length),
                 H(S2.dst.MaximumLength), H(us_hash(&S2.dst)));
    } else if (op == 4) {
        ULONG val = 0xA5A5A5A5u, base = kRbase[c % 6];
        us_init(&u1, kRnum[b % 12]);
        st = p_RtlUnicodeStringToInteger(&u1, base, &val);
        snprintf(v, vn, "str2int:%lu,b%lu:%08lX:%lX", H(b % 12), H(base), H(st), H(val));
    } else if (op == 5) {
        static const ULONG kVal[5] = { 0, 255, 0xFFFFFFFFu, 12345, 0x80000000u };
        ULONG base = kRbase[c % 6];
        out.Buffer = wb;
        out.Length = 0x77;
        out.MaximumLength = (USHORT)((d % 3) == 0 ? 6 : (d % 3) == 1 ? 8 * sizeof(WCHAR) : sizeof(wb));
        wmemset(wb, L'#', 128);
        st = p_RtlIntegerToUnicodeString(kVal[b % 5], base, &out);
        w2a(wb, st >= 0 ? out.Length / sizeof(WCHAR) : 0, ab, sizeof(ab));
        snprintf(v, vn, "int2str:%lX,b%lu,max%lu:%08lX:len%lu:%s:nul%d", H(kVal[b % 5]), H(base), H(out.MaximumLength), H(st),
                 H(out.Length), ab, st >= 0 && out.Length < out.MaximumLength ? wb[out.Length / 2] == 0 : -1);
    } else if (op == 6) {
        static const char *const kCs[6] = { "123", " -45", "0x1F", "+0b11", "", "99999999999" };
        ULONG val = 0xA5A5A5A5u, base = kRbase[c % 6];
        st = p_RtlCharToInteger(kCs[b % 6], base, &val);
        snprintf(v, vn, "char2int:%lu,b%lu:%08lX:%lX", H(b % 6), H(base), H(st), H(val));
    } else if (op == 7) {
        SW_ASTR as;
        char abuf[64];
        int alloc = (int)(d & 1);
        /* ASCII and Latin-1 only: other scripts depend on the ANSI code page */
        static const uint32_t kAnsiSafe[8] = { 0, 1, 2, 3, 4, 7, 8, 11 };
        b = kAnsiSafe[b % 8];
        us_pick(&u1, b);
        as.Buffer = abuf;
        as.Length = 0;
        as.MaximumLength = (USHORT)((c & 1) ? sizeof(abuf) : 4);
        memset(abuf, '#', sizeof(abuf));
        st = p_RtlUnicodeStringToAnsiString(&as, &u1, (BOOLEAN)alloc);
        uint32_t h = st >= 0 && as.Buffer ? fnv_acc(2166136261u, as.Buffer, as.Length) : 0;
        snprintf(v, vn, "u2a:s%lu,al%d,max%lu:%08lX:len%lu,h%08lX", H(b % 12), alloc, H(alloc ? 0 : as.MaximumLength), H(st),
                 H(st >= 0 ? as.Length : 0), H(h));
        if (alloc && st >= 0) p_RtlFreeAnsiString(&as);
    } else if (op == 8) {
        static const char *const kA[6] = { "Hello", "", "caf\xE9", "abc def", "x", "Hello, longer ANSI text" };
        SW_ASTR as;
        int alloc = (int)(d & 1);
        p_RtlInitAnsiString(&as, kA[b % 6]);
        out.Buffer = wb;
        out.Length = 0;
        out.MaximumLength = (USHORT)((c & 1) ? sizeof(wb) : 6);
        st = p_RtlAnsiStringToUnicodeString(&out, &as, (BOOLEAN)alloc);
        snprintf(v, vn, "a2u:s%lu,al%d,max%lu:%08lX:len%lu,h%08lX", H(b % 6), alloc, H(alloc ? 0 : out.MaximumLength), H(st),
                 H(st >= 0 ? out.Length : 0), H(st >= 0 ? us_hash(&out) : 0));
        if (alloc && st >= 0) p_RtlFreeUnicodeString(&out);
    } else if (op == 9) {
        const char *s = kRutf8[b % 10];
        ULONG need = 0x5A5A, got = 0x5A5A, cap = (c % 3) == 0 ? 2 : (c % 3) == 1 ? 6 : (ULONG)sizeof(wb);
        SW_NTSTATUS s0 = p_RtlUTF8ToUnicodeN(NULL, 0, &need, s, (ULONG)strlen(s));
        wmemset(wb, 0, 128);
        st = p_RtlUTF8ToUnicodeN(wb, cap, &got, s, (ULONG)strlen(s));
        snprintf(v, vn, "utf8to16:%lu,cap%lu:%08lX:%lu|%08lX:%lu,h%08lX", H(b % 10), H(cap), H(s0), H(need), H(st), H(got),
                 H(fnv_acc(2166136261u, wb, got < sizeof(wb) ? got : sizeof(wb))));
    } else if (op == 10) {
        char ob[64];
        const WCHAR *s = kRs[b % 12];
        ULONG n = (ULONG)wcslen(s) * sizeof(WCHAR), need = 0x5A5A, got = 0x5A5A, cap = (c % 3) == 0 ? 3 : (c % 3) == 1 ? 7 : 64;
        SW_NTSTATUS s0 = p_RtlUnicodeToUTF8N(NULL, 0, &need, s, n);
        memset(ob, 0, sizeof(ob));
        st = p_RtlUnicodeToUTF8N(ob, cap, &got, s, n);
        snprintf(v, vn, "utf16to8:%lu,cap%lu:%08lX:%lu|%08lX:%lu,h%08lX", H(b % 12), H(cap), H(s0), H(need), H(st), H(got),
                 H(fnv_acc(2166136261u, ob, got < sizeof(ob) ? got : sizeof(ob))));
    } else if (op == 11) {
        static const WCHAR *const kTy[8] = { L"a\\b", L"\\x", L"C:x", L"\\\\?", L"\\\\.", L"//?/C:/x", L"", L"\\\\.\\x" };
        const WCHAR *p1 = kRpath[b % 16], *p2 = kTy[c % 8];
        snprintf(v, vn, "pathtype:%lu,%lu:%lu,%lu", H(b % 16), H(c % 8), H(p_RtlDetermineDosPathNameType_U(p1)),
                 H(p_RtlDetermineDosPathNameType_U(p2)));
    } else if (op == 12) {
        WCHAR *fp = (WCHAR *)1;
        ULONG cap = (c & 1) ? (ULONG)sizeof(wb) : 10;
        wmemset(wb, L'#', 128);
        ULONG r = p_RtlGetFullPathName_U(kRpath[b % 16], cap, wb, &fp);
        wb[127] = 0;
        w2a(wb, r < cap ? r / sizeof(WCHAR) : 0, ab, sizeof(ab));
        snprintf(v, vn, "fullpath:%lu,cap%lu:%lu:%s:fp%ld", H(b % 16), H(cap), H(r), r < cap ? ab : "-",
                 fp == (WCHAR *)1 ? -2L : fp ? (long)(fp - wb) : -1L);
    } else if (op == 13) {
        WCHAR *fp = (WCHAR *)1;
        memset(&out, 0, sizeof(out));
        BOOLEAN r = p_RtlDosPathNameToNtPathName_U(kRpath[b % 16], &out, (c & 1) ? &fp : NULL, NULL);
        w2a(out.Buffer, r ? out.Length / sizeof(WCHAR) : 0, ab, sizeof(ab));
        snprintf(v, vn, "ntpath:%lu:%d:len%lu:%s:fp%ld", H(b % 16), r, H(r ? out.Length : 0), r ? ab : "-",
                 !(c & 1) || fp == (WCHAR *)1 ? -2L : fp && r ? (long)(fp - out.Buffer) : -1L);
        if (r) p_RtlFreeUnicodeString(&out);
    } else if (op == 14) {
        ULONG h = 0xA5A5A5A5u, algo = (ULONG)(c % 3); /* 0 default, 1 X65599, 2 invalid */
        BOOLEAN ci = (BOOLEAN)(d & 1);
        us_pick(&u1, b);
        st = p_RtlHashUnicodeString(&u1, ci, algo, &h);
        snprintf(v, vn, "hash:%lu,ci%d,al%lu:%08lX:%08lX", H(b % 12), ci, H(algo), H(st), H(h));
    } else {
        us_pick(&u1, b);
        out.Buffer = wb;
        out.Length = 0x33;
        out.MaximumLength = (USHORT)((c & 1) ? sizeof(wb) : 6);
        p_RtlCopyUnicodeString(&out, (d & 1) ? &u1 : NULL);
        snprintf(v, vn, "copy:%lu,max%lu,src%lu:len%lu,h%08lX,eq%d", H(b % 12), H(out.MaximumLength), H(d & 1), H(out.Length),
                 H(us_hash(&out)), p_RtlEqualUnicodeString(&out, &u1, FALSE));
    }
}

static void fuzz_nt_rtl_str(void)
{
    const uint64_t seed = 0x8402A7C5D1E30001ULL;
    HMODULE n = GetModuleHandleW(L"ntdll.dll");
    LOAD(n, RtlInitUnicodeString); LOAD(n, RtlInitUnicodeStringEx); LOAD(n, RtlInitAnsiString); LOAD(n, RtlUpcaseUnicodeString);
    LOAD(n, RtlDowncaseUnicodeString); LOAD(n, RtlCompareUnicodeString); LOAD(n, RtlEqualUnicodeString);
    LOAD(n, RtlPrefixUnicodeString); LOAD(n, RtlAppendUnicodeStringToString); LOAD(n, RtlAppendUnicodeToString);
    LOAD(n, RtlUnicodeStringToInteger); LOAD(n, RtlIntegerToUnicodeString); LOAD(n, RtlCharToInteger);
    LOAD(n, RtlUnicodeStringToAnsiString); LOAD(n, RtlAnsiStringToUnicodeString); LOAD(n, RtlFreeUnicodeString);
    LOAD(n, RtlFreeAnsiString); LOAD(n, RtlUTF8ToUnicodeN); LOAD(n, RtlUnicodeToUTF8N); LOAD(n, RtlDetermineDosPathNameType_U);
    LOAD(n, RtlGetFullPathName_U); LOAD(n, RtlDosPathNameToNtPathName_U); LOAD(n, RtlHashUnicodeString);
    LOAD(n, RtlCopyUnicodeString);
    int ok = p_RtlInitUnicodeString && p_RtlInitUnicodeStringEx && p_RtlInitAnsiString && p_RtlUpcaseUnicodeString &&
             p_RtlDowncaseUnicodeString && p_RtlCompareUnicodeString && p_RtlEqualUnicodeString && p_RtlPrefixUnicodeString &&
             p_RtlAppendUnicodeStringToString && p_RtlAppendUnicodeToString && p_RtlUnicodeStringToInteger &&
             p_RtlIntegerToUnicodeString && p_RtlCharToInteger && p_RtlUnicodeStringToAnsiString &&
             p_RtlAnsiStringToUnicodeString && p_RtlFreeUnicodeString && p_RtlFreeAnsiString && p_RtlUTF8ToUnicodeN &&
             p_RtlUnicodeToUTF8N && p_RtlDetermineDosPathNameType_U && p_RtlGetFullPathName_U &&
             p_RtlDosPathNameToNtPathName_U && p_RtlHashUnicodeString && p_RtlCopyUnicodeString;
    memset(&S2, 0, sizeof(S2));
    S2.dst.Buffer = S2.buf;
    S2.dst.MaximumLength = (USHORT)sizeof(S2.buf);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.nt_rtl_str.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        rtl_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 3: kernel32 thread pool v2 (completion awaited on events) + private HEAP_NO_SERIALIZE heaps (200 steps)
 * ========================================================================= */
static struct {
    PTP_POOL pool;
    PTP_CLEANUP_GROUP grp;
    TP_CALLBACK_ENVIRON env;
    int env_ok;
    PTP_WORK work;
    int work_in_grp;
    PTP_WAIT wait;
    PTP_TIMER timer;
    HANDLE ev_set, ev_unset, done;
    HANDLE heap;
    DWORD heap_flags;
    SIZE_T heap_max;
    BYTE *blk[6];
    SIZE_T sz[6];
} S3;
static volatile LONG g_tp_work, g_tp_simple, g_tp_simple_goal, g_tp_timer, g_tp_timer_goal;
static volatile DWORD g_tp_wait_res;

static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE i, PVOID ctx, PTP_WORK w)
{
    (void)i; (void)ctx; (void)w;
    InterlockedIncrement(&g_tp_work);
}

static void CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE i, PVOID ctx)
{
    (void)i; (void)ctx;
    if (InterlockedIncrement(&g_tp_simple) == g_tp_simple_goal) SetEvent(S3.done);
}

static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE i, PVOID ctx, PTP_WAIT w, TP_WAIT_RESULT r)
{
    (void)i; (void)ctx; (void)w;
    g_tp_wait_res = r;
    SetEvent(S3.done);
}

static void CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE i, PVOID ctx, PTP_TIMER t)
{
    (void)i; (void)ctx; (void)t;
    if (InterlockedIncrement(&g_tp_timer) == g_tp_timer_goal) SetEvent(S3.done);
}

/* Callback environment: private pool and/or cleanup group per step bits. */
static PTP_CALLBACK_ENVIRON tp_env(uint32_t bits)
{
    if (!(bits & 3)) return NULL;
    InitializeThreadpoolEnvironment(&S3.env);
    if ((bits & 1) && S3.pool) SetThreadpoolCallbackPool(&S3.env, S3.pool);
    if ((bits & 2) && S3.grp) SetThreadpoolCallbackCleanupGroup(&S3.env, S3.grp, NULL);
    return &S3.env;
}

static void tp_close_work(void)
{
    if (!S3.work) return;
    WaitForThreadpoolWorkCallbacks(S3.work, FALSE);
    CloseThreadpoolWork(S3.work);
    S3.work = NULL;
    S3.work_in_grp = 0;
}

/* Members of the cleanup group are closed by CloseThreadpoolCleanupGroupMembers: forget them. */
static void tp_close_group(BOOL cancel)
{
    if (!S3.grp) return;
    CloseThreadpoolCleanupGroupMembers(S3.grp, cancel, NULL);
    if (S3.work_in_grp) { S3.work = NULL; S3.work_in_grp = 0; }
    CloseThreadpoolCleanupGroup(S3.grp);
    S3.grp = NULL;
}

static void tp_close_wait(void)
{
    if (!S3.wait) return;
    SetThreadpoolWait(S3.wait, NULL, NULL);
    WaitForThreadpoolWaitCallbacks(S3.wait, TRUE);
    CloseThreadpoolWait(S3.wait);
    S3.wait = NULL;
}

static void tp_close_timer(void)
{
    if (!S3.timer) return;
    SetThreadpoolTimer(S3.timer, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(S3.timer, TRUE);
    CloseThreadpoolTimer(S3.timer);
    S3.timer = NULL;
}

static void heap_drop(void)
{
    if (S3.heap) HeapDestroy(S3.heap);
    S3.heap = NULL;
    memset(S3.blk, 0, sizeof(S3.blk));
    memset(S3.sz, 0, sizeof(S3.sz));
}

static int pat_ok(const BYTE *p, SIZE_T n, BYTE seed)
{
    for (SIZE_T i = 0; i < n; i++) if (p[i] != (BYTE)(seed + i)) return 0;
    return 1;
}

static void pat_fill(BYTE *p, SIZE_T n, BYTE seed)
{
    for (SIZE_T i = 0; i < n; i++) p[i] = (BYTE)(seed + i);
}

static int zero_ok(const BYTE *p, SIZE_T n)
{
    for (SIZE_T i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

static int live_blocks(void)
{
    int n = 0;
    for (int i = 0; i < 6; i++) n += S3.blk[i] != NULL;
    return n;
}

static const SIZE_T kHsz[8] = { 0, 1, 24, 100, 4000, 70000, 600000, ~(SIZE_T)0xF };

static void tph_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int s = (int)(a % 6);
    if (op == 0) {
        static const DWORD kMax[4] = { 1, 2, 4, 8 }; /* never 0: callbacks would never run */
        static const DWORD kMin[4] = { 0, 1, 3, 8 };
        if (S3.pool && (b & 1)) {
            /* objects bound to the pool go first */
            tp_close_work();
            tp_close_wait();
            tp_close_timer();
            tp_close_group(FALSE);
            CloseThreadpool(S3.pool);
            S3.pool = NULL;
        }
        if (!S3.pool) S3.pool = CreateThreadpool(NULL);
        if (!S3.pool) { snprintf(v, vn, "pool:none:%lu", H(GetLastError())); return; }
        SetThreadpoolThreadMaximum(S3.pool, kMax[c % 4]);
        SetLastError(0);
        BOOL r = SetThreadpoolThreadMinimum(S3.pool, kMin[d % 4]);
        DWORD e = GetLastError();
        snprintf(v, vn, "pool:re%lu:max%lu,min%lu:%d:%lu", H(b & 1), H(kMax[c % 4]), H(kMin[d % 4]), r, H(r ? 0 : e));
    } else if (op == 1 || op == 2) {
        int n = (int)(c % 5) + 1;
        LONG w0 = g_tp_work;
        if (op == 1 || !S3.work) {
            tp_close_work();
            PTP_CALLBACK_ENVIRON env = tp_env(b);
            S3.work = CreateThreadpoolWork(tp_work_cb, NULL, env);
            S3.work_in_grp = env && (b & 2) && S3.grp;
            if (env) DestroyThreadpoolEnvironment(env);
        }
        if (!S3.work) { snprintf(v, vn, "work:none:%lu", H(GetLastError())); return; }
        for (int i = 0; i < n; i++) SubmitThreadpoolWork(S3.work);
        WaitForThreadpoolWorkCallbacks(S3.work, FALSE);
        snprintf(v, vn, "work:%s,e%lu,n%d:ran%ld", op == 1 ? "new" : "reuse", H(b & 3), n, (long)(g_tp_work - w0));
    } else if (op == 3) {
        int n = (int)(c % 4) + 1, sub = 0;
        PTP_CALLBACK_ENVIRON env = tp_env(b & 1); /* never in the group: simple callbacks have no handle to close */
        ResetEvent(S3.done);
        g_tp_simple = 0;
        g_tp_simple_goal = n;
        for (int i = 0; i < n; i++) sub += TrySubmitThreadpoolCallback(tp_simple_cb, NULL, env) != 0;
        if (env) DestroyThreadpoolEnvironment(env);
        DWORD w = sub == n ? WaitForSingleObject(S3.done, 10000) : WAIT_FAILED;
        snprintf(v, vn, "simple:e%lu,n%d:sub%d:%s:ran%ld", H(b & 1), n, sub, w == WAIT_OBJECT_0 ? "done" : "timeout",
                 (long)g_tp_simple);
    } else if (op == 4) {
        uint32_t k = c % 4;
        if (!S3.wait) {
            PTP_CALLBACK_ENVIRON env = tp_env(b & 1);
            S3.wait = CreateThreadpoolWait(tp_wait_cb, NULL, env);
            if (env) DestroyThreadpoolEnvironment(env);
        }
        if (!S3.wait) { snprintf(v, vn, "wait:none:%lu", H(GetLastError())); return; }
        ResetEvent(S3.done);
        g_tp_wait_res = 0xDEAD;
        if (k == 3) {
            /* arm on a never-signalled event, then cancel: no callback may run */
            FILETIME ft;
            ULARGE_INTEGER due;
            due.QuadPart = (ULONGLONG)(-600000000LL); /* 60 s relative */
            ft.dwLowDateTime = due.LowPart;
            ft.dwHighDateTime = due.HighPart;
            SetThreadpoolWait(S3.wait, S3.ev_unset, &ft);
            SetThreadpoolWait(S3.wait, NULL, NULL);
            WaitForThreadpoolWaitCallbacks(S3.wait, TRUE);
            snprintf(v, vn, "wait:cancel:res%lX,fired%d", H(g_tp_wait_res), WaitForSingleObject(S3.done, 0) == WAIT_OBJECT_0);
            return;
        }
        FILETIME ft, *pft = NULL;
        if (k != 0) {
            ULARGE_INTEGER due;
            due.QuadPart = (ULONGLONG)(k == 1 ? -200000LL /* 20 ms */ : 0LL /* already due */);
            ft.dwLowDateTime = due.LowPart;
            ft.dwHighDateTime = due.HighPart;
            pft = &ft;
        }
        /* k 0: pre-signalled event, no timeout; k 1/2: never-signalled event times out */
        SetThreadpoolWait(S3.wait, k == 0 ? S3.ev_set : S3.ev_unset, pft);
        DWORD w = WaitForSingleObject(S3.done, 10000);
        WaitForThreadpoolWaitCallbacks(S3.wait, FALSE);
        snprintf(v, vn, "wait:k%lu:%s:res%lX", H(k), w == WAIT_OBJECT_0 ? "done" : "timeout", H(g_tp_wait_res));
    } else if (op == 5) {
        uint32_t k = c % 4;
        if (!S3.timer) {
            PTP_CALLBACK_ENVIRON env = tp_env(b & 1);
            S3.timer = CreateThreadpoolTimer(tp_timer_cb, NULL, env);
            if (env) DestroyThreadpoolEnvironment(env);
        }
        if (!S3.timer) { snprintf(v, vn, "timer:none:%lu", H(GetLastError())); return; }
        FILETIME ft;
        ULARGE_INTEGER due;
        ResetEvent(S3.done);
        g_tp_timer = 0;
        g_tp_timer_goal = k == 2 ? 3 : 1;
        due.QuadPart = (ULONGLONG)(k == 0 ? -100000LL /* 10 ms */ : k == 1 ? 0LL : k == 2 ? -50000LL : -600000000LL /* 60 s */);
        ft.dwLowDateTime = due.LowPart;
        ft.dwHighDateTime = due.HighPart;
        BOOL set0 = IsThreadpoolTimerSet(S3.timer);
        SetThreadpoolTimer(S3.timer, &ft, k == 2 ? 15 : 0, 0);
        if (k == 3) {
            /* far due time: certainly still pending, then cancelled */
            BOOL set1 = IsThreadpoolTimerSet(S3.timer);
            SetThreadpoolTimer(S3.timer, NULL, 0, 0);
            WaitForThreadpoolTimerCallbacks(S3.timer, TRUE);
            snprintf(v, vn, "timer:cancel:set%d,%d->%d:fired%ld", set0, set1, IsThreadpoolTimerSet(S3.timer), (long)g_tp_timer);
            return;
        }
        DWORD w = WaitForSingleObject(S3.done, 10000);
        SetThreadpoolTimer(S3.timer, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(S3.timer, TRUE);
        /* periodic timers may fire again before the cancel: only "reached the goal" is logged */
        snprintf(v, vn, "timer:k%lu:%s:goal%d:after%d", H(k), w == WAIT_OBJECT_0 ? "done" : "timeout", g_tp_timer >= g_tp_timer_goal,
                 IsThreadpoolTimerSet(S3.timer));
    } else if (op == 6) {
        uint32_t k = b % 3;
        LONG w0 = g_tp_work;
        if (k == 0) {
            int had = S3.grp != NULL;
            tp_close_group(FALSE);
            S3.grp = CreateThreadpoolCleanupGroup();
            snprintf(v, vn, "group:new:had%d:%d", had, S3.grp != NULL);
            return;
        }
        if (!S3.grp) { snprintf(v, vn, "group:none"); return; }
        int inw = S3.work_in_grp, n = 0;
        if (inw) { n = (int)(c % 4) + 1; for (int i = 0; i < n; i++) SubmitThreadpoolWork(S3.work); }
        /* cancel=TRUE only when nothing can be pending (no submissions in this step) */
        tp_close_group(k == 2 && !n);
        snprintf(v, vn, "group:close:cancel%d,work%d,n%d:ran%ld:work_left%d", k == 2 && !n, inw, n, (long)(g_tp_work - w0),
                 S3.work != NULL);
    } else if (op == 7) {
        static const SIZE_T kInit[3] = { 0, 4096, 65536 }, kMaxH[4] = { 0, 65536, 1, 262144 };
        static const DWORD kFl[2] = { 0, HEAP_CREATE_ENABLE_EXECUTE };
        heap_drop();
        /* HEAP_NO_SERIALIZE always: no low-fragmentation heap, so block placement is deterministic */
        S3.heap_flags = HEAP_NO_SERIALIZE | kFl[(c >> 4) % 2];
        S3.heap_max = kMaxH[d % 4];
        SetLastError(0);
        S3.heap = HeapCreate(S3.heap_flags, kInit[c % 3], S3.heap_max);
        DWORD e = GetLastError();
        ULONG hc = 0xFF;
        SIZE_T rl = 0;
        BOOL q = S3.heap ? HeapQueryInformation(S3.heap, HeapCompatibilityInformation, &hc, sizeof(hc), &rl) : -1;
        snprintf(v, vn, "heap:new:fl%lX,i%lu,m%lu:%d:%lu|compat%d:%lu", H(S3.heap_flags), H(c % 3), H(d % 4), S3.heap != NULL,
                 H(S3.heap ? 0 : e), q, H(hc));
    } else if (!S3.heap) {
        snprintf(v, vn, "heap:none:op%lu", H(op));
    } else if (op == 8) {
        DWORD fl = (b & 1) ? HEAP_ZERO_MEMORY : 0;
        SIZE_T n = kHsz[c % 8];
        if (S3.blk[s]) HeapFree(S3.heap, 0, S3.blk[s]);
        S3.blk[s] = (BYTE *)HeapAlloc(S3.heap, fl, n);
        S3.sz[s] = S3.blk[s] ? n : 0;
        SIZE_T hs = S3.blk[s] ? HeapSize(S3.heap, 0, S3.blk[s]) : 0;
        int z = S3.blk[s] && fl ? zero_ok(S3.blk[s], n) : -1;
        if (S3.blk[s]) pat_fill(S3.blk[s], n, (BYTE)s);
        snprintf(v, vn, "alloc%d:fl%lX,n%lu:%d:size%lu,zero%d|live%d", s, H(fl), H(n), S3.blk[s] != NULL, H(hs), z, live_blocks());
    } else if (op == 9) {
        static const DWORD kFl[4] = { 0, HEAP_ZERO_MEMORY, HEAP_REALLOC_IN_PLACE_ONLY, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY };
        if (!S3.blk[s]) { snprintf(v, vn, "realloc%d:none", s); return; }
        DWORD fl = kFl[b % 4];
        SIZE_T n = kHsz[c % 7], old = S3.sz[s];
        BYTE *p = (BYTE *)HeapReAlloc(S3.heap, fl, S3.blk[s], n);
        int same = p ? p == S3.blk[s] : -1, keep = -1, z = -1;
        if (p) {
            SIZE_T m = old < n ? old : n;
            keep = pat_ok(p, m, (BYTE)s);
            if ((fl & HEAP_ZERO_MEMORY) && n > old) z = zero_ok(p + old, n - old);
            S3.blk[s] = p;
            S3.sz[s] = n;
            pat_fill(p, n, (BYTE)s);
        }
        /* on failure the old block stays valid and owned by the slot */
        snprintf(v, vn, "realloc%d:fl%lX,%lu->%lu:%d:inplace%d,keep%d,zero%d,size%lu", s, H(fl), H(old), H(n), p != NULL, same, keep,
                 z, H(HeapSize(S3.heap, 0, S3.blk[s])));
    } else if (op == 10) {
        BOOL all = HeapValidate(S3.heap, 0, NULL);
        BOOL one = S3.blk[s] ? HeapValidate(S3.heap, 0, S3.blk[s]) : -1;
        SIZE_T hs = S3.blk[s] ? HeapSize(S3.heap, 0, S3.blk[s]) : 0;
        snprintf(v, vn, "validate%d:all%d,blk%d:size%lu/%lu,pat%d", s, all, one, H(hs), H(S3.sz[s]),
                 S3.blk[s] ? pat_ok(S3.blk[s], S3.sz[s], (BYTE)s) : -1);
    } else if (op == 11) {
        BOOL r = S3.blk[s] ? HeapFree(S3.heap, (b & 1) ? HEAP_NO_SERIALIZE : 0, S3.blk[s]) : HeapFree(S3.heap, 0, NULL);
        int had = S3.blk[s] != NULL;
        S3.blk[s] = NULL;
        S3.sz[s] = 0;
        snprintf(v, vn, "free%d:had%d:%d|live%d", s, had, r, live_blocks());
    } else if (op == 12) {
        PROCESS_HEAP_ENTRY he;
        int busy = 0, walked = 0;
        SetLastError(0);
        SIZE_T big = HeapCompact(S3.heap, 0);
        DWORD e = GetLastError();
        BOOL lk = HeapLock(S3.heap), ul = lk ? HeapUnlock(S3.heap) : -1;
        memset(&he, 0, sizeof(he));
        while (walked < 10000 && HeapWalk(S3.heap, &he)) {
            walked++;
            busy += (he.wFlags & PROCESS_HEAP_ENTRY_BUSY) != 0;
        }
        DWORD we = GetLastError();
        snprintf(v, vn, "walk:compact%d:%lu|lock%d,%d|busy%d,live%d,end%lu", big > 0, H(big ? 0 : e), lk, ul, busy, live_blocks(),
                 H(we));
    } else {
        ULONG lfh = 2, hc = 0xFF;
        SetLastError(0);
        /* the LFH cannot be enabled on a HEAP_NO_SERIALIZE heap: this must fail and leave the heap standard */
        BOOL r = HeapSetInformation(S3.heap, HeapCompatibilityInformation, &lfh, sizeof(lfh));
        DWORD e = GetLastError();
        HeapQueryInformation(S3.heap, HeapCompatibilityInformation, &hc, sizeof(hc), NULL);
        SIZE_T n = kHsz[4 + c % 4];
        void *p = HeapAlloc(S3.heap, 0, n);
        int ok = p != NULL;
        if (p) HeapFree(S3.heap, 0, p);
        snprintf(v, vn, "lfh:%d:%lu:compat%lu|big%lu,max%lu:%d", r, H(r ? 0 : e), H(hc), H(n), H(S3.heap_max), ok);
    }
}

static void fuzz_k32_tp_heap(void)
{
    const uint64_t seed = 0x8403B9F0E6A70001ULL;
    memset(&S3, 0, sizeof(S3));
    S3.ev_set = CreateEventW(NULL, TRUE, TRUE, NULL);
    S3.ev_unset = CreateEventW(NULL, TRUE, FALSE, NULL);
    S3.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    S3.heap_flags = HEAP_NO_SERIALIZE;
    S3.heap = HeapCreate(S3.heap_flags, 0, 0); /* growable; op 7 replaces it */
    int ok = S3.ev_set && S3.ev_unset && S3.done && S3.heap;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.k32_tp_heap.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        tph_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    tp_close_work();
    tp_close_wait();
    tp_close_timer();
    tp_close_group(FALSE);
    if (S3.pool) CloseThreadpool(S3.pool);
    heap_drop();
    if (S3.ev_set) CloseHandle(S3.ev_set);
    if (S3.ev_unset) CloseHandle(S3.ev_unset);
    if (S3.done) CloseHandle(S3.done);
}

/* =========================================================================
 * DOMAIN 4: advapi32 SIDs, account lookups, read-only LSA policy and SCM queries (200 steps)
 * ========================================================================= */
typedef struct { ULONG Length; HANDLE RootDirectory; SW_USTR *ObjectName; ULONG Attributes; void *Sd, *Qos; } SW_OA;
typedef struct { SW_USTR Name; PSID Sid; } SW_TRUST;
typedef struct { ULONG Entries; SW_TRUST *Domains; } SW_REFDOMS;
typedef struct { int Use; PSID Sid; LONG DomainIndex; ULONG Flags; } SW_TSID2;
typedef struct { int Use; SW_USTR Name; LONG DomainIndex; } SW_TNAME;

static BOOL (WINAPI *p_ConvertStringSidToSidW)(LPCWSTR, PSID *);
static BOOL (WINAPI *p_ConvertSidToStringSidW)(PSID, LPWSTR *);
static BOOL (WINAPI *p_CreateWellKnownSid)(int, PSID, PSID, DWORD *);
static BOOL (WINAPI *p_IsWellKnownSid)(PSID, int);
static BOOL (WINAPI *p_EqualSid)(PSID, PSID);
static BOOL (WINAPI *p_EqualPrefixSid)(PSID, PSID);
static BOOL (WINAPI *p_IsValidSid)(PSID);
static DWORD (WINAPI *p_GetLengthSid)(PSID);
static PUCHAR (WINAPI *p_GetSidSubAuthorityCount)(PSID);
static DWORD (WINAPI *p_GetSidLengthRequired)(UCHAR);
static BOOL (WINAPI *p_LookupAccountSidW)(LPCWSTR, PSID, LPWSTR, DWORD *, LPWSTR, DWORD *, int *);
static BOOL (WINAPI *p_LookupAccountNameW)(LPCWSTR, LPCWSTR, PSID, DWORD *, LPWSTR, DWORD *, int *);
static SW_NTSTATUS (WINAPI *p_LsaOpenPolicy)(SW_USTR *, SW_OA *, ACCESS_MASK, HANDLE *);
static SW_NTSTATUS (WINAPI *p_LsaClose)(HANDLE);
static SW_NTSTATUS (WINAPI *p_LsaFreeMemory)(PVOID);
static SW_NTSTATUS (WINAPI *p_LsaQueryInformationPolicy)(HANDLE, int, PVOID *);
static SW_NTSTATUS (WINAPI *p_LsaLookupNames2)(HANDLE, ULONG, ULONG, SW_USTR *, SW_REFDOMS **, SW_TSID2 **);
static SW_NTSTATUS (WINAPI *p_LsaLookupSids)(HANDLE, ULONG, PSID *, SW_REFDOMS **, SW_TNAME **);
static SW_NTSTATUS (WINAPI *p_LsaRetrievePrivateData)(HANDLE, SW_USTR *, SW_USTR **);
static ULONG (WINAPI *p_LsaNtStatusToWinError)(SW_NTSTATUS);
static SC_HANDLE (WINAPI *p_OpenSCManagerW)(LPCWSTR, LPCWSTR, DWORD);
static SC_HANDLE (WINAPI *p_OpenServiceW)(SC_HANDLE, LPCWSTR, DWORD);
static BOOL (WINAPI *p_CloseServiceHandle)(SC_HANDLE);
static BOOL (WINAPI *p_QueryServiceStatusEx)(SC_HANDLE, int, LPBYTE, DWORD, DWORD *);
static BOOL (WINAPI *p_QueryServiceConfigW)(SC_HANDLE, LPQUERY_SERVICE_CONFIGW, DWORD, DWORD *);
static BOOL (WINAPI *p_QueryServiceConfig2W)(SC_HANDLE, DWORD, LPBYTE, DWORD, DWORD *);
static BOOL (WINAPI *p_GetServiceDisplayNameW)(SC_HANDLE, LPCWSTR, LPWSTR, DWORD *);
static BOOL (WINAPI *p_GetServiceKeyNameW)(SC_HANDLE, LPCWSTR, LPWSTR, DWORD *);

/* Well-known SIDs only: domain/machine SIDs would leak the host identity. */
static const WCHAR *const kSidStr[12] = {
    L"S-1-1-0", L"S-1-5-18", L"S-1-5-32-544", L"WD", L"BA", L"SY", L"S-1-5-32", L"S-1-0x5-32-545",
    L"S-1", L"S-2-5-18", L"S-1-5-32-544-", L"LS"
};
static const int kWks[8] = { 1 /* World */, 22 /* LocalSystem */, 26 /* BuiltinAdministrators */, 27 /* BuiltinUsers */,
                             38 /* AccountAdministrator: needs a domain */, 23 /* LocalService */, 999, 2 /* Local */ };
static const WCHAR *const kAcct[8] = {
    L"Everyone", L"SYSTEM", L"NT AUTHORITY\\SYSTEM", L"BUILTIN\\Administrators", L"Administrators", L"SW84NoSuchAccount",
    L"NT AUTHORITY\\LOCAL SERVICE", L"BUILTIN\\Users"
};
/* Always-running built-in services and names that do not exist. */
static const WCHAR *const kSvc[6] = { L"RpcSs", L"EventLog", L"Schedule", L"rpcss", L"SW84NoSuchService", L"" };

static struct { PSID sid[2]; HANDLE pol[2]; SC_HANDLE scm, svc[2]; } S4;

static void sid_str(PSID sid, char *o, size_t on)
{
    LPWSTR s = NULL;
    if (sid && p_ConvertSidToStringSidW(sid, &s) && s) {
        w2a(s, 64, o, on);
        LocalFree(s);
    } else snprintf(o, on, "-");
}

static void sid_drop(int i)
{
    if (S4.sid[i]) LocalFree(S4.sid[i]);
    S4.sid[i] = NULL;
}

static void svc_status(SC_HANDLE h, DWORD cap, char *o, size_t on)
{
    BYTE buf[sizeof(SERVICE_STATUS_PROCESS) + 8];
    DWORD need = 0x5A5A;
    SERVICE_STATUS_PROCESS sp;
    memset(buf, 0, sizeof(buf));
    SetLastError(0);
    BOOL r = p_QueryServiceStatusEx(h, 0 /* SC_STATUS_PROCESS_INFO */, buf, cap, &need);
    DWORD e = GetLastError();
    memcpy(&sp, buf, sizeof(sp));
    /* the PID is never logged */
    snprintf(o, on, "st:%d:%lu:need%lu|ty%lX,cs%lu,ca%lX,ex%lu,fl%lX", r, H(r ? 0 : e), H(r ? 0 : need), H(sp.dwServiceType),
             H(sp.dwCurrentState), H(sp.dwControlsAccepted), H(sp.dwWin32ExitCode), H(sp.dwServiceFlags));
}

static void lsa_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int i = (int)(a & 1);
    char s1[72], s2[72];
    WCHAR n1[128], n2[128];
    if (op == 0) {
        PSID sid = NULL;
        SetLastError(0);
        BOOL r = p_ConvertStringSidToSidW(kSidStr[b % 12], &sid);
        DWORD e = GetLastError();
        sid_str(sid, s1, sizeof(s1));
        if (r && sid) { sid_drop(i); S4.sid[i] = sid; } else if (sid) LocalFree(sid);
        snprintf(v, vn, "str2sid%d:%lu:%d:%lu:%s", i, H(b % 12), r, H(r ? 0 : e), s1);
    } else if (op == 1) {
        BYTE buf[SECURITY_MAX_SID_SIZE];
        DWORD cb = (c % 3) == 0 ? 0 : (c % 3) == 1 ? 8 : (DWORD)sizeof(buf), cb0 = cb;
        int t = kWks[b % 8];
        SetLastError(0);
        BOOL r = p_CreateWellKnownSid(t, NULL, cb ? (PSID)buf : NULL, &cb);
        DWORD e = GetLastError();
        if (r) sid_str((PSID)buf, s1, sizeof(s1)); else snprintf(s1, sizeof(s1), "-");
        snprintf(v, vn, "wks:%d,cb%lu:%d:%lu:cb%lu:%s|is%d", t, H(cb0), r, H(r ? 0 : e), H(cb), s1,
                 r ? p_IsWellKnownSid((PSID)buf, t) : -1);
    } else if (op == 2) {
        PSID x = S4.sid[i], y = S4.sid[i ^ 1];
        if (!x) { snprintf(v, vn, "sid%d:none", i); return; }
        PUCHAR pc = p_GetSidSubAuthorityCount(x);
        UCHAR n = (UCHAR)(b % 17);
        snprintf(v, vn, "sid%d:valid%d,len%lu,sub%u|req%u:%lu|eq%d,pre%d|wks%d", i, p_IsValidSid(x), H(p_GetLengthSid(x)),
                 pc ? (unsigned)*pc : 999u, (unsigned)n, H(p_GetSidLengthRequired(n)), y ? p_EqualSid(x, y) : -1,
                 y ? p_EqualPrefixSid(x, y) : -1, p_IsWellKnownSid(x, kWks[c % 8]));
    } else if (op == 3) {
        PSID x = S4.sid[i];
        DWORD cn = (c & 1) ? 128 : (c & 2) ? 3 : 0, cd = (d & 1) ? 128 : 0, cn0 = cn, cd0 = cd;
        int use = -1;
        if (!x) { snprintf(v, vn, "sid2name%d:none", i); return; }
        n1[0] = n2[0] = 0;
        SetLastError(0);
        BOOL r = p_LookupAccountSidW(NULL, x, cn ? n1 : NULL, &cn, cd ? n2 : NULL, &cd, &use);
        DWORD e = GetLastError();
        w2a(n1, r ? 40 : 0, s1, sizeof(s1));
        w2a(n2, r ? 40 : 0, s2, sizeof(s2));
        snprintf(v, vn, "sid2name%d:c%lu,%lu:%d:%lu:cn%lu,cd%lu,use%d:%s\\%s", i, H(cn0), H(cd0), r, H(r ? 0 : e), H(cn), H(cd),
                 r ? use : -1, s2, s1);
    } else if (op == 4) {
        BYTE sb[SECURITY_MAX_SID_SIZE];
        DWORD cb = (c & 1) ? (DWORD)sizeof(sb) : 0, cd = (d & 1) ? 128 : 0, cb0 = cb, cd0 = cd;
        int use = -1;
        n2[0] = 0;
        SetLastError(0);
        BOOL r = p_LookupAccountNameW(NULL, kAcct[b % 8], cb ? (PSID)sb : NULL, &cb, cd ? n2 : NULL, &cd, &use);
        DWORD e = GetLastError();
        if (r) sid_str((PSID)sb, s1, sizeof(s1)); else snprintf(s1, sizeof(s1), "-");
        w2a(n2, r ? 40 : 0, s2, sizeof(s2));
        snprintf(v, vn, "name2sid:%lu,c%lu,%lu:%d:%lu:cb%lu,cd%lu,use%d:%s:%s", H(b % 8), H(cb0), H(cd0), r, H(r ? 0 : e), H(cb),
                 H(cd), r ? use : -1, s1, s2);
    } else if (op == 5) {
        /* POLICY_LOOKUP_NAMES 0x800, POLICY_VIEW_LOCAL_INFORMATION 0x1, POLICY_GET_PRIVATE_INFORMATION 0x4 */
        static const ACCESS_MASK kAcc[4] = { 0x800 | 0x1, 0x800, 0x4, MAXIMUM_ALLOWED };
        SW_OA oa;
        HANDLE h = NULL;
        memset(&oa, 0, sizeof(oa));
        oa.Length = (c & 3) == 3 ? 0 : (ULONG)sizeof(oa);
        if (S4.pol[i]) { p_LsaClose(S4.pol[i]); S4.pol[i] = NULL; }
        SW_NTSTATUS st = p_LsaOpenPolicy(NULL, &oa, kAcc[b % 4], &h);
        if (st >= 0) S4.pol[i] = h;
        snprintf(v, vn, "lsaopen%d:a%lu,len%lu:%08lX:%lu", i, H(b % 4), H(oa.Length), H(st), H(p_LsaNtStatusToWinError(st)));
    } else if (op == 6) {
        static const int kCls[5] = { 3 /* PrimaryDomain */, 5 /* AccountDomain */, 12 /* DnsDomain */, 2 /* AuditEvents */, 99 };
        PVOID info = NULL;
        if (!S4.pol[i]) { snprintf(v, vn, "lsaquery%d:none", i); return; }
        int cls = kCls[b % 5];
        SW_NTSTATUS st = p_LsaQueryInformationPolicy(S4.pol[i], cls, &info);
        int extra = -1;
        if (st >= 0 && info && (cls == 3 || cls == 5)) {
            SW_TRUST t;
            memcpy(&t, info, sizeof(t));
            extra = t.Sid != NULL; /* names and SIDs identify the host: presence only */
        } else if (st >= 0 && info && cls == 2) {
            BOOLEAN mode;
            memcpy(&mode, info, sizeof(mode));
            extra = mode;
        }
        if (info) p_LsaFreeMemory(info);
        snprintf(v, vn, "lsaquery%d:c%d:%08lX:%lu:info%d,x%d", i, cls, H(st), H(p_LsaNtStatusToWinError(st)), info != NULL, extra);
    } else if (op == 7) {
        SW_USTR names[3];
        SW_REFDOMS *doms = NULL;
        SW_TSID2 *sids = NULL;
        ULONG n = 1 + c % 3;
        char out[96] = "";
        if (!S4.pol[i]) { snprintf(v, vn, "lsanames%d:none", i); return; }
        for (ULONG k = 0; k < n; k++) {
            const WCHAR *nm = kAcct[(b + k * 3) % 8];
            names[k].Buffer = (WCHAR *)nm;
            names[k].Length = names[k].MaximumLength = (USHORT)(wcslen(nm) * sizeof(WCHAR));
        }
        SW_NTSTATUS st = p_LsaLookupNames2(S4.pol[i], 0, n, names, &doms, &sids);
        for (ULONG k = 0; sids && k < n; k++) {
            char ss[48];
            sid_str(sids[k].Use == 8 /* SidTypeUnknown */ ? NULL : sids[k].Sid, ss, sizeof(ss));
            size_t L = strlen(out);
            snprintf(out + L, sizeof(out) - L, "%s%d/%ld/%s", k ? "," : "", sids[k].Use, (long)sids[k].DomainIndex, ss);
        }
        ULONG nd = doms ? doms->Entries : 0;
        if (doms) p_LsaFreeMemory(doms);
        if (sids) p_LsaFreeMemory(sids);
        snprintf(v, vn, "lsanames%d:%lu,n%lu:%08lX:doms%lu:%s", i, H(b % 8), H(n), H(st), H(nd), out);
    } else if (op == 8) {
        PSID list[2];
        SW_REFDOMS *doms = NULL;
        SW_TNAME *names = NULL;
        ULONG n = 0;
        char out[96] = "";
        if (!S4.pol[i]) { snprintf(v, vn, "lsasids%d:none", i); return; }
        if (S4.sid[0]) list[n++] = S4.sid[0];
        if (S4.sid[1] && (c & 1)) list[n++] = S4.sid[1];
        if (!n) { snprintf(v, vn, "lsasids%d:nosid", i); return; }
        SW_NTSTATUS st = p_LsaLookupSids(S4.pol[i], n, list, &doms, &names);
        for (ULONG k = 0; names && k < n; k++) {
            char nm[40];
            w2a(names[k].Name.Buffer, names[k].Name.Length / sizeof(WCHAR), nm, sizeof(nm));
            size_t L = strlen(out);
            snprintf(out + L, sizeof(out) - L, "%s%d/%ld/%s", k ? "," : "", names[k].Use, (long)names[k].DomainIndex, nm);
        }
        ULONG nd = doms ? doms->Entries : 0;
        if (doms) p_LsaFreeMemory(doms);
        if (names) p_LsaFreeMemory(names);
        snprintf(v, vn, "lsasids%d:n%lu:%08lX:doms%lu:%s", i, H(n), H(st), H(nd), out);
    } else if (op == 9) {
        static const WCHAR kKey[] = L"SW84_NoSuchSecret";
        SW_USTR key, *data = NULL;
        if (!S4.pol[i]) { snprintf(v, vn, "lsasecret%d:none", i); return; }
        key.Buffer = (WCHAR *)kKey;
        key.Length = key.MaximumLength = (USHORT)(wcslen(kKey) * sizeof(WCHAR));
        SW_NTSTATUS st = p_LsaRetrievePrivateData(S4.pol[i], &key, &data);
        if (data) p_LsaFreeMemory(data);
        SW_NTSTATUS sc = (b & 1) ? p_LsaClose(S4.pol[i]) : 1;
        if (b & 1) S4.pol[i] = NULL;
        snprintf(v, vn, "lsasecret%d:%08lX:%lu:data%d|close%08lX", i, H(st), H(p_LsaNtStatusToWinError(st)), data != NULL, H(sc));
    } else if (op == 10) {
        static const DWORD kAcc[4] = { SC_MANAGER_CONNECT, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE, GENERIC_READ,
                                       SC_MANAGER_CONNECT | 0x08000000 /* bogus bit */ };
        static const WCHAR *const kDb[3] = { NULL, L"ServicesActive", L"SW84NoSuchDb" };
        if (S4.svc[0] || S4.svc[1]) {
            for (int k = 0; k < 2; k++) if (S4.svc[k]) { p_CloseServiceHandle(S4.svc[k]); S4.svc[k] = NULL; }
        }
        if (S4.scm) { p_CloseServiceHandle(S4.scm); S4.scm = NULL; }
        SetLastError(0);
        S4.scm = p_OpenSCManagerW(NULL, kDb[c % 3], kAcc[b % 4]);
        DWORD e = GetLastError();
        snprintf(v, vn, "scm:a%lu,db%lu:%d:%lu", H(b % 4), H(c % 3), S4.scm != NULL, H(S4.scm ? 0 : e));
    } else if (op == 11) {
        static const DWORD kAcc[3] = { SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS };
        static const DWORD kCap[3] = { 0, 8, (DWORD)sizeof(SERVICE_STATUS_PROCESS) };
        char st[128];
        if (!S4.scm) S4.scm = p_OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (!S4.scm) { snprintf(v, vn, "svc%d:noscm", i); return; }
        if (S4.svc[i]) { p_CloseServiceHandle(S4.svc[i]); S4.svc[i] = NULL; }
        SetLastError(0);
        S4.svc[i] = p_OpenServiceW(S4.scm, kSvc[b % 6], kAcc[c % 3]);
        DWORD e = GetLastError();
        if (S4.svc[i]) svc_status(S4.svc[i], kCap[d % 3], st, sizeof(st)); else snprintf(st, sizeof(st), "-");
        snprintf(v, vn, "svc%d:%lu,a%lu:%d:%lu|%s", i, H(b % 6), H(c % 3), S4.svc[i] != NULL, H(S4.svc[i] ? 0 : e), st);
    } else if (op == 12) {
        static BYTE cfg[8192];
        DWORD need = 0x5A5A;
        if (!S4.svc[i]) { snprintf(v, vn, "svccfg%d:none", i); return; }
        SetLastError(0);
        BOOL r0 = p_QueryServiceConfigW(S4.svc[i], NULL, 0, &need);
        DWORD e0 = GetLastError();
        if (c & 1) {
            DWORD n2b = 0;
            SetLastError(0);
            BOOL r = p_QueryServiceConfigW(S4.svc[i], (LPQUERY_SERVICE_CONFIGW)cfg, sizeof(cfg), &n2b);
            DWORD e = GetLastError();
            QUERY_SERVICE_CONFIGW q;
            memcpy(&q, cfg, sizeof(q));
            snprintf(v, vn, "svccfg%d:%d,%lu,need%d|%d:%lu:ty%lX,start%lu,err%lu,tag%lu,bin%08lX,acct%08lX,dn%08lX", i, r0, H(e0),
                     need > 0 && need != 0x5A5A, r, H(r ? 0 : e), H(r ? q.dwServiceType : 0), H(r ? q.dwStartType : 0),
                     H(r ? q.dwErrorControl : 0), H(r ? q.dwTagId : 0), H(r ? wfnv(q.lpBinaryPathName) : 0),
                     H(r ? wfnv(q.lpServiceStartName) : 0), H(r ? wfnv(q.lpDisplayName) : 0));
        } else {
            static const DWORD kLvl[6] = { 1 /* DESCRIPTION */, 2 /* FAILURE_ACTIONS */, 3 /* DELAYED_AUTO_START */,
                                           5 /* SERVICE_SID_INFO */, 7 /* PRESHUTDOWN */, 99 };
            DWORD lvl = kLvl[d % 6], n2b = 0x5A5A;
            DWORD cap = (d & 8) ? 2 : (DWORD)sizeof(cfg);
            memset(cfg, 0, 64);
            SetLastError(0);
            BOOL r = p_QueryServiceConfig2W(S4.svc[i], lvl, cfg, cap, &n2b);
            DWORD e = GetLastError();
            DWORD w0 = 0, w1 = 0;
            const WCHAR *desc = NULL;
            if (r) {
                memcpy(&w0, cfg, sizeof(w0));
                if (lvl == 1) memcpy(&desc, cfg, sizeof(desc));
                else if (lvl == 2) memcpy(&w1, cfg + offsetof(SERVICE_FAILURE_ACTIONSW, cActions), sizeof(w1));
            }
            snprintf(v, vn, "svccfg2_%d:l%lu,cap%lu:%d:%lu:need%d|w%lX,%lX,d%08lX", i, H(lvl), H(cap), r, H(r ? 0 : e),
                     !r && n2b != 0x5A5A && n2b > 0, H(lvl == 1 ? 0 : w0), H(w1), H(desc ? wfnv(desc) : 0));
        }
    } else {
        DWORD cc = (c & 1) ? 128 : (c & 2) ? 4 : 0, cc0 = cc;
        if (!S4.scm) S4.scm = p_OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (!S4.scm) { snprintf(v, vn, "svcname:noscm"); return; }
        n1[0] = n2[0] = 0;
        SetLastError(0);
        BOOL r = p_GetServiceDisplayNameW(S4.scm, kSvc[b % 6], cc ? n1 : NULL, &cc);
        DWORD e = GetLastError();
        DWORD ck = 128;
        BOOL r2 = r ? p_GetServiceKeyNameW(S4.scm, n1, n2, &ck) : -1;
        w2a(n2, r2 == TRUE ? 40 : 0, s2, sizeof(s2));
        snprintf(v, vn, "svcname:%lu,c%lu:%d:%lu:cc%lu,h%08lX|key%d:%s", H(b % 6), H(cc0), r, H(r ? 0 : e), H(cc),
                 H(r ? wfnv(n1) : 0), r2, s2);
    }
}

static void fuzz_adv_svc_lsa(void)
{
    const uint64_t seed = 0x8404A5D7E1C90001ULL;
    HMODULE m = LoadLibraryA("advapi32.dll");
    LOAD(m, ConvertStringSidToSidW); LOAD(m, ConvertSidToStringSidW); LOAD(m, CreateWellKnownSid); LOAD(m, IsWellKnownSid);
    LOAD(m, EqualSid); LOAD(m, EqualPrefixSid); LOAD(m, IsValidSid); LOAD(m, GetLengthSid); LOAD(m, GetSidSubAuthorityCount);
    LOAD(m, GetSidLengthRequired); LOAD(m, LookupAccountSidW); LOAD(m, LookupAccountNameW); LOAD(m, LsaOpenPolicy);
    LOAD(m, LsaClose); LOAD(m, LsaFreeMemory); LOAD(m, LsaQueryInformationPolicy); LOAD(m, LsaLookupNames2);
    LOAD(m, LsaLookupSids); LOAD(m, LsaRetrievePrivateData); LOAD(m, LsaNtStatusToWinError); LOAD(m, OpenSCManagerW);
    LOAD(m, OpenServiceW); LOAD(m, CloseServiceHandle); LOAD(m, QueryServiceStatusEx); LOAD(m, QueryServiceConfigW);
    LOAD(m, QueryServiceConfig2W); LOAD(m, GetServiceDisplayNameW); LOAD(m, GetServiceKeyNameW);
    int ok = p_ConvertStringSidToSidW && p_ConvertSidToStringSidW && p_CreateWellKnownSid && p_IsWellKnownSid && p_EqualSid &&
             p_EqualPrefixSid && p_IsValidSid && p_GetLengthSid && p_GetSidSubAuthorityCount && p_GetSidLengthRequired &&
             p_LookupAccountSidW && p_LookupAccountNameW && p_LsaOpenPolicy && p_LsaClose && p_LsaFreeMemory &&
             p_LsaQueryInformationPolicy && p_LsaLookupNames2 && p_LsaLookupSids && p_LsaRetrievePrivateData &&
             p_LsaNtStatusToWinError && p_OpenSCManagerW && p_OpenServiceW && p_CloseServiceHandle && p_QueryServiceStatusEx &&
             p_QueryServiceConfigW && p_QueryServiceConfig2W && p_GetServiceDisplayNameW && p_GetServiceKeyNameW;
    memset(&S4, 0, sizeof(S4));
    if (ok) {
        /* well-known SIDs, a lookup/view policy handle and an SCM connection to start from */
        SW_OA oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = (ULONG)sizeof(oa);
        p_ConvertStringSidToSidW(L"S-1-1-0", &S4.sid[0]);
        p_ConvertStringSidToSidW(L"S-1-5-32-544", &S4.sid[1]);
        if (p_LsaOpenPolicy(NULL, &oa, 0x800 | 0x1, &S4.pol[0]) < 0) S4.pol[0] = NULL;
        S4.scm = p_OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.adv_svc_lsa.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        lsa_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    for (int i = 0; i < 2; i++) {
        sid_drop(i);
        if (S4.pol[i]) p_LsaClose(S4.pol[i]);
        if (S4.svc[i]) p_CloseServiceHandle(S4.svc[i]);
    }
    if (S4.scm) p_CloseServiceHandle(S4.scm);
}

/* =========================================================================
 * DOMAIN 5: ole32 docfiles on an HGLOBAL ILockBytes: nested storages/streams, transactions, property sets (200 steps)
 * ========================================================================= */
static const GUID SW_IID_PropSetStg = { 0x0000013a, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kFmt[5] = {
    { 0x84a1b2c3, 0x0001, 0x4d84, { 0x84, 0x84, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 } },
    { 0x84a1b2c3, 0x0002, 0x4d84, { 0x84, 0x84, 0x00, 0x11, 0x22, 0x33, 0x44, 0x66 } },
    { 0xf29f85e0, 0x4ff9, 0x1068, { 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3, 0xd9 } }, /* SummaryInformation */
    { 0xd5cdd502, 0x2e9c, 0x101b, { 0x93, 0x97, 0x08, 0x00, 0x2b, 0x2c, 0xf9, 0xae } }, /* DocSummaryInformation */
    { 0xd5cdd505, 0x2e9c, 0x101b, { 0x93, 0x97, 0x08, 0x00, 0x2b, 0x2c, 0xf9, 0xae } }  /* UserDefinedProperties */
};
static const GUID kCls[3] = {
    { 0x84c1a5e0, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } },
    { 0x00000000, 0x0000, 0x0000, { 0, 0, 0, 0, 0, 0, 0, 0 } },
    { 0x84c1a5e0, 0x2222, 0x4333, { 0x84, 0x44, 0x55, 0x55, 0x66, 0x66, 0x77, 0x77 } }
};

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static void (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_FreePropVariantArray)(ULONG, PROPVARIANT *);
static HRESULT (WINAPI *p_CreateILockBytesOnHGlobal)(HGLOBAL, BOOL, ILockBytes **);
static HRESULT (WINAPI *p_StgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);
static HRESULT (WINAPI *p_StgOpenStorageOnILockBytes)(ILockBytes *, IStorage *, DWORD, SNB, DWORD, IStorage **);

static const WCHAR *const kEl[7] = {
    L"Alpha", L"beta", L"Gamma.Stream", L"ALPHA", L"\x0005" L"SW84Set", L"", L"averyveryverylongelementnamebeyond31chars"
};
#define STG_RW_EX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)

static struct {
    ILockBytes *lb;
    IStorage *root, *sub[2];
    IStream *stm[2];
    IPropertySetStorage *pss;
    IPropertyStorage *ps[2];
    int ini;
    int gen0, par1; /* sub[1] is a child of sub[0] iff par1 == gen0 (sub[0]'s parent is always the root) */
} S5;

static void rel(void *pp)
{
    IUnknown **p = (IUnknown **)pp;
    if (*p) (*p)->lpVtbl->Release(*p);
    *p = NULL;
}

/* Children first; a released parent leaves any still-open child reverted (never dangling). */
static void stg_close_all(void)
{
    rel(&S5.ps[0]);
    rel(&S5.ps[1]);
    rel(&S5.pss);
    rel(&S5.stm[0]);
    rel(&S5.stm[1]);
    rel(&S5.sub[1]);
    rel(&S5.sub[0]);
    rel(&S5.root);
    S5.gen0++;
    S5.par1 = -1;
}

/* 0 = root, 1/2 = sub storages */
static IStorage *stg_pick(uint32_t k)
{
    return k % 3 == 0 ? S5.root : S5.sub[k % 3 - 1];
}

static unsigned long lb_size(void)
{
    STATSTG st;
    memset(&st, 0, sizeof(st));
    if (FAILED(S5.lb->lpVtbl->Stat(S5.lb, &st, STATFLAG_NONAME))) return 0xFFFFFFFFul;
    return (unsigned long)st.cbSize.QuadPart;
}

/* Element listing: names, types and stream sizes. Element times are wall-clock and never part of it. */
static void stg_list(IStorage *s, char *o, size_t on, const WCHAR *find, const FILETIME *mt, int *mt_eq)
{
    IEnumSTATSTG *en = NULL;
    uint32_t h = 2166136261u;
    int n = 0;
    HRESULT hr = s->lpVtbl->EnumElements(s, 0, NULL, 0, &en);
    if (mt_eq) *mt_eq = -1;
    while (en && n < 64) {
        STATSTG st;
        ULONG got = 0;
        memset(&st, 0, sizeof(st));
        if (en->lpVtbl->Next(en, 1, &st, &got) != S_OK || got != 1) break;
        n++;
        h = fnv_acc(h, st.pwcsName ? st.pwcsName : L"", (st.pwcsName ? wcslen(st.pwcsName) : 0) * sizeof(WCHAR));
        DWORD rec[2];
        rec[0] = st.type;
        rec[1] = st.type == STGTY_STREAM ? (DWORD)st.cbSize.QuadPart : 0;
        h = fnv_acc(h, rec, sizeof(rec));
        if (find && mt_eq && st.pwcsName && !_wcsicmp(st.pwcsName, find))
            *mt_eq = st.mtime.dwLowDateTime == mt->dwLowDateTime && st.mtime.dwHighDateTime == mt->dwHighDateTime;
        if (st.pwcsName) p_CoTaskMemFree(st.pwcsName);
    }
    if (en) en->lpVtbl->Release(en);
    snprintf(o, on, "ls%08lX:n%d,h%08lX", H(hr), n, H(h));
}

static void prop_spec(PROPSPEC *ps, uint32_t k)
{
    static const PROPID kId[6] = { 2, 3, 4, 0x1000, 0 /* dictionary: invalid to write */, 1 /* codepage */ };
    static const WCHAR *const kNm[2] = { L"SW84Name", L"sw84name" };
    if (k % 8 >= 6) { ps->ulKind = PRSPEC_LPWSTR; ps->lpwstr = (LPOLESTR)kNm[k % 8 - 6]; }
    else { ps->ulKind = PRSPEC_PROPID; ps->propid = kId[k % 8]; }
}

static void prop_val(PROPVARIANT *pv, uint32_t k)
{
    static ULONG vec[4] = { 1, 2, 0xFFFFFFFFu, 84 };
    static BYTE blob[5] = { 0x84, 0, 0xFF, 7, 9 };
    static LONG byref = 1234;
    memset(pv, 0, sizeof(*pv));
    switch (k % 7) {
    case 0: pv->vt = VT_I4; pv->lVal = -84; break;
    case 1: pv->vt = VT_LPWSTR; pv->pwszVal = (LPWSTR)L"SW84 value"; break;
    case 2: pv->vt = VT_FILETIME; pv->filetime.dwLowDateTime = 0x12345678; pv->filetime.dwHighDateTime = 0x01D84000; break;
    case 3: pv->vt = VT_BLOB; pv->blob.cbSize = 5; pv->blob.pBlobData = blob; break;
    case 4: pv->vt = VT_VECTOR | VT_UI4; pv->caul.cElems = 4; pv->caul.pElems = vec; break;
    case 5: pv->vt = VT_I2; pv->iVal = 1252; break;
    default: pv->vt = VT_BYREF | VT_I4; pv->plVal = &byref; break; /* not a legal property type */
    }
}

static uint32_t prop_hash(const PROPVARIANT *pv)
{
    uint32_t h = fnv_acc(2166136261u, &pv->vt, sizeof(pv->vt));
    switch (pv->vt) {
    case VT_I4: return fnv_acc(h, &pv->lVal, sizeof(pv->lVal));
    case VT_I2: return fnv_acc(h, &pv->iVal, sizeof(pv->iVal));
    case VT_LPWSTR: return pv->pwszVal ? fnv_acc(h, pv->pwszVal, wcslen(pv->pwszVal) * sizeof(WCHAR)) : h;
    case VT_LPSTR: return pv->pszVal ? fnv_acc(h, pv->pszVal, strlen(pv->pszVal)) : h;
    case VT_FILETIME: return fnv_acc(h, &pv->filetime, sizeof(pv->filetime));
    case VT_BLOB: return pv->blob.pBlobData ? fnv_acc(h, pv->blob.pBlobData, pv->blob.cbSize) : h;
    case VT_VECTOR | VT_UI4: return pv->caul.pElems ? fnv_acc(h, pv->caul.pElems, pv->caul.cElems * sizeof(ULONG)) : h;
    default: return h;
    }
}

static void ole_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char ls[48];
    HRESULT hr;
    int i = (int)(a & 1);
    if (op == 0) {
        static const DWORD kMode[4] = { STGM_CREATE | STG_RW_EX, STGM_CREATE | STG_RW_EX | STGM_TRANSACTED, STG_RW_EX,
                                        STGM_READ | STGM_SHARE_DENY_WRITE };
        uint32_t k = b % 4;
        int create = !S5.ini || (c & 3) == 0;
        stg_close_all();
        if (create) hr = p_StgCreateDocfileOnILockBytes(S5.lb, kMode[k < 2 ? k : (k & 1)], 0, &S5.root);
        else hr = p_StgOpenStorageOnILockBytes(S5.lb, NULL, (kMode[k] & ~(DWORD)STGM_CREATE) | ((d & 1) ? STGM_TRANSACTED : 0), NULL,
                                               0, &S5.root);
        if (S5.root) {
            S5.ini = 1;
            S5.root->lpVtbl->QueryInterface(S5.root, &SW_IID_PropSetStg, (void **)&S5.pss);
            stg_list(S5.root, ls, sizeof(ls), NULL, NULL, NULL);
        } else snprintf(ls, sizeof(ls), "-");
        snprintf(v, vn, "root:%s,m%lu,t%lu:%08lX:pss%d:%s:lb%lu", create ? "create" : "open", H(k), H(d & 1), H(hr), S5.pss != NULL,
                 ls, lb_size());
        return;
    }
    if (!S5.root) { snprintf(v, vn, "noroot:op%lu", H(op)); return; }
    if (op == 1 || op == 2) {
        IStorage *par = (c & 4) ? S5.sub[0] : S5.root, *ns = NULL;
        const WCHAR *nm = kEl[b % 7];
        DWORD mode = STG_RW_EX | ((d & 1) ? STGM_TRANSACTED : 0) | (op == 1 && (d & 2) ? STGM_CREATE : 0);
        if ((d & 0x1C) == 0) mode = STGM_READWRITE | STGM_SHARE_DENY_WRITE; /* not exclusive: invalid for a child */
        if (!par) { snprintf(v, vn, "stg%d:noparent", i); return; }
        if (par == S5.sub[i]) { snprintf(v, vn, "stg%d:self", i); return; }
        hr = op == 1 ? par->lpVtbl->CreateStorage(par, nm, mode, 0, 0, &ns) : par->lpVtbl->OpenStorage(par, nm, NULL, mode, NULL, 0, &ns);
        if (ns) {
            rel(&S5.sub[i]);
            S5.sub[i] = ns;
            if (i == 0) S5.gen0++;
            else S5.par1 = par == S5.root ? -1 : S5.gen0;
        }
        snprintf(v, vn, "stg%d:%s:p%d,n%lu,m%lX:%08lX", i, op == 1 ? "create" : "open", par == S5.root ? 0 : 1, H(b % 7), H(mode), H(hr));
    } else if (op == 3 || op == 4) {
        IStorage *par = stg_pick(c);
        IStream *ns = NULL;
        const WCHAR *nm = kEl[b % 7];
        DWORD mode = STG_RW_EX | (op == 3 && (d & 2) ? STGM_CREATE : 0) | ((d & 0x1C) == 4 ? STGM_TRANSACTED : 0);
        if ((d & 0x1C) == 8) mode = STGM_READ | STGM_SHARE_DENY_NONE;
        if (!par) { snprintf(v, vn, "stm%d:noparent", i); return; }
        hr = op == 3 ? par->lpVtbl->CreateStream(par, nm, mode, 0, 0, &ns) : par->lpVtbl->OpenStream(par, nm, NULL, mode, 0, &ns);
        if (ns) { rel(&S5.stm[i]); S5.stm[i] = ns; }
        snprintf(v, vn, "stm%d:%s:p%lu,n%lu,m%lX:%08lX", i, op == 3 ? "create" : "open", H(c % 3), H(b % 7), H(mode), H(hr));
    } else if (op == 5) {
        static const ULONG kN[6] = { 0, 1, 100, 4095, 4097, 9000 };
        static BYTE buf[9000], rb[256];
        IStream *s = S5.stm[i];
        ULONG wr = 0x5A5A, rd = 0x5A5A, n = kN[b % 6];
        LARGE_INTEGER mv;
        ULARGE_INTEGER np;
        STATSTG st;
        if (!s) { snprintf(v, vn, "stmio%d:none", i); return; }
        for (ULONG k = 0; k < n; k++) buf[k] = (BYTE)(k * 7 + i);
        HRESULT hw = s->lpVtbl->Write(s, buf, n, &wr);
        mv.QuadPart = (c & 1) ? -(LONGLONG)(c % 300) : (LONGLONG)(c % 300);
        np.QuadPart = 0xFFFFFFFF;
        HRESULT hs = s->lpVtbl->Seek(s, mv, (DWORD)((c >> 1) % 3), &np);
        memset(rb, 0, sizeof(rb));
        HRESULT hrd = s->lpVtbl->Read(s, rb, (ULONG)(d % 256), &rd);
        memset(&st, 0, sizeof(st));
        HRESULT ht = s->lpVtbl->Stat(s, &st, STATFLAG_NONAME);
        snprintf(v, vn, "stmio%d:w%lu:%08lX,%lu|seek%ld,o%lu:%08lX,%lu|r%lu:%08lX,%lu,h%08lX|stat%08lX:%lu", i, H(n), H(hw), H(wr),
                 (long)mv.QuadPart, H((c >> 1) % 3), H(hs), H((unsigned long)np.QuadPart), H(d % 256), H(hrd), H(rd),
                 H(fnv_acc(2166136261u, rb, rd < sizeof(rb) ? rd : sizeof(rb))), H(ht), H((unsigned long)st.cbSize.QuadPart));
    } else if (op == 6) {
        IStream *s = S5.stm[i];
        ULARGE_INTEGER sz;
        STATSTG st;
        if (!s) { snprintf(v, vn, "stmsize%d:none", i); return; }
        sz.QuadPart = (b % 4) == 3 ? 0 : (ULONGLONG)(b % 6000);
        hr = s->lpVtbl->SetSize(s, sz);
        HRESULT hc = s->lpVtbl->Commit(s, STGC_DEFAULT), hv = (c & 1) ? s->lpVtbl->Revert(s) : S_FALSE;
        memset(&st, 0, sizeof(st));
        HRESULT ht = s->lpVtbl->Stat(s, &st, STATFLAG_NONAME);
        snprintf(v, vn, "stmsize%d:%lu:%08lX|commit%08lX,revert%08lX|stat%08lX:%lu,ty%lu,m%lX", i, H((unsigned long)sz.QuadPart), H(hr),
                 H(hc), H(hv), H(ht), H((unsigned long)st.cbSize.QuadPart), H(st.type), H(st.grfMode));
    } else if (op == 7 || op == 8) {
        static const DWORD kCf[4] = { STGC_DEFAULT, STGC_ONLYIFCURRENT, STGC_OVERWRITE, STGC_DANGEROUSLYCOMMITMERELYTODISKCACHE };
        IStorage *s = stg_pick(b);
        if (!s) { snprintf(v, vn, "%s:none", op == 7 ? "commit" : "revert"); return; }
        hr = op == 7 ? s->lpVtbl->Commit(s, kCf[c % 4]) : s->lpVtbl->Revert(s);
        stg_list(s, ls, sizeof(ls), NULL, NULL, NULL);
        STATSTG st;
        memset(&st, 0, sizeof(st));
        HRESULT hs = S5.stm[0] ? S5.stm[0]->lpVtbl->Stat(S5.stm[0], &st, STATFLAG_NONAME) : S_FALSE;
        snprintf(v, vn, "%s:s%lu,f%lu:%08lX:%s|stm0:%08lX|lb%lu", op == 7 ? "commit" : "revert", H(b % 3), H(c % 4), H(hr), ls, H(hs),
                 lb_size());
    } else if (op == 9) {
        IStorage *src = stg_pick(b), *dst = stg_pick(c);
        if (!src || !dst) { snprintf(v, vn, "copyto:none"); return; }
        /* never into itself or a descendant (the root is above every sub storage): that could recurse without end */
        if (src == dst || src == S5.root || (src == S5.sub[0] && dst == S5.sub[1] && S5.par1 == S5.gen0)) {
            snprintf(v, vn, "copyto:%lu->%lu:skip", H(b % 3), H(c % 3));
            return;
        }
        hr = src->lpVtbl->CopyTo(src, 0, NULL, NULL, dst);
        stg_list(dst, ls, sizeof(ls), NULL, NULL, NULL);
        snprintf(v, vn, "copyto:%lu->%lu:%08lX:%s", H(b % 3), H(c % 3), H(hr), ls);
    } else if (op == 10) {
        IStorage *src = stg_pick(b), *dst = stg_pick(c);
        if (!src || !dst) { snprintf(v, vn, "move:none"); return; }
        DWORD fl = (DWORD)(d % 3); /* STGMOVE_MOVE, STGMOVE_COPY, STGMOVE_SHALLOWCOPY */
        hr = src->lpVtbl->MoveElementTo(src, kEl[a % 7], dst, kEl[(a >> 3) % 5], fl);
        stg_list(src, ls, sizeof(ls), NULL, NULL, NULL);
        snprintf(v, vn, "move:%lu->%lu,n%lu->%lu,f%lu:%08lX:%s", H(b % 3), H(c % 3), H(a % 7), H((a >> 3) % 5), H(fl), H(hr), ls);
    } else if (op == 11) {
        IStorage *s = stg_pick(b);
        if (!s) { snprintf(v, vn, "rename:none"); return; }
        hr = s->lpVtbl->RenameElement(s, kEl[c % 7], kEl[d % 7]);
        stg_list(s, ls, sizeof(ls), NULL, NULL, NULL);
        snprintf(v, vn, "rename:s%lu,%lu->%lu:%08lX:%s", H(b % 3), H(c % 7), H(d % 7), H(hr), ls);
    } else if (op == 12) {
        IStorage *s = stg_pick(b);
        if (!s) { snprintf(v, vn, "destroy:none"); return; }
        hr = s->lpVtbl->DestroyElement(s, kEl[c % 7]);
        stg_list(s, ls, sizeof(ls), NULL, NULL, NULL);
        STATSTG st;
        memset(&st, 0, sizeof(st));
        HRESULT hs = S5.stm[i] ? S5.stm[i]->lpVtbl->Stat(S5.stm[i], &st, STATFLAG_NONAME) : S_FALSE;
        snprintf(v, vn, "destroy:s%lu,n%lu:%08lX:%s|stm%d:%08lX", H(b % 3), H(c % 7), H(hr), ls, i, H(hs));
    } else if (op == 13) {
        IStorage *s = stg_pick(b);
        FILETIME ft;
        int eq = -1;
        if (!s) { snprintf(v, vn, "times:none"); return; }
        ft.dwLowDateTime = 0x84000000u + (DWORD)(c % 1000);
        ft.dwHighDateTime = 0x01D90000u;
        const WCHAR *nm = (d & 3) == 3 ? NULL : kEl[d % 3];
        hr = s->lpVtbl->SetElementTimes(s, nm, &ft, NULL, &ft);
        stg_list(s, ls, sizeof(ls), nm, &ft, &eq);
        snprintf(v, vn, "times:s%lu,n%ld:%08lX:mt_eq%d:%s", H(b % 3), nm ? (long)(d % 3) : -1L, H(hr), eq, ls);
    } else if (op == 14) {
        IStorage *s = stg_pick(b);
        STATSTG st;
        int ci = -1;
        if (!s) { snprintf(v, vn, "class:none"); return; }
        hr = (c & 4) ? S_FALSE : s->lpVtbl->SetClass(s, &kCls[c % 3]);
        memset(&st, 0, sizeof(st));
        HRESULT hs = s->lpVtbl->Stat(s, &st, (d & 1) ? STATFLAG_DEFAULT : STATFLAG_NONAME);
        for (int k = 0; k < 3; k++) if (!memcmp(&st.clsid, &kCls[k], sizeof(GUID))) ci = k;
        char nm[40];
        w2a(st.pwcsName, 39, nm, sizeof(nm));
        if (st.pwcsName) p_CoTaskMemFree(st.pwcsName);
        snprintf(v, vn, "class:s%lu,c%ld:%08lX|stat%08lX:ty%lu,m%lX,cls%d,bits%lX,name:%s", H(b % 3), (c & 4) ? -1L : (long)(c % 3),
                 H(hr), H(hs), H(st.type), H(st.grfMode), ci, H(st.grfStateBits), nm);
    } else if (op == 15) {
        static const DWORD kFl[4] = { PROPSETFLAG_DEFAULT, PROPSETFLAG_NONSIMPLE, PROPSETFLAG_ANSI, PROPSETFLAG_CASE_SENSITIVE };
        IPropertyStorage *np = NULL;
        uint32_t f = b % 5, k = c % 4;
        if (!S5.pss) { snprintf(v, vn, "pset%d:nopss", i); return; }
        if (d % 4 == 3) {
            rel(&S5.ps[i]);
            hr = S5.pss->lpVtbl->Delete(S5.pss, &kFmt[f]);
            snprintf(v, vn, "pset%d:delete:f%lu:%08lX", i, H(f), H(hr));
            return;
        }
        if (!(d & 1)) hr = S5.pss->lpVtbl->Create(S5.pss, &kFmt[f], (c & 8) ? &kCls[0] : NULL, kFl[k], STGM_CREATE | STG_RW_EX, &np);
        else hr = S5.pss->lpVtbl->Open(S5.pss, &kFmt[f], (d % 4 == 1) ? STG_RW_EX : STGM_READ | STGM_SHARE_EXCLUSIVE, &np);
        if (np) { rel(&S5.ps[i]); S5.ps[i] = np; }
        STATPROPSETSTG ss;
        int fe = -1;
        memset(&ss, 0, sizeof(ss));
        HRESULT hs = np ? np->lpVtbl->Stat(np, &ss) : S_FALSE;
        for (int q = 0; np && q < 5; q++) if (!memcmp(&ss.fmtid, &kFmt[q], sizeof(GUID))) fe = q;
        /* STATPROPSETSTG also carries times and the OS version: never logged */
        snprintf(v, vn, "pset%d:%s:f%lu,fl%lX,cls%lu:%08lX|stat%08lX:fmt%d,clsid0%d,fl%lX", i, !(d & 1) ? "create" : "open", H(f),
                 H(kFl[k]), H((c >> 3) & 1), H(hr), H(hs), fe, np ? !memcmp(&ss.clsid, &kCls[0], sizeof(GUID)) : -1,
                 H(ss.grfFlags));
    } else if (op == 16) {
        IPropertyStorage *p = S5.ps[i];
        PROPSPEC sp[3];
        PROPVARIANT pv[3], rv[3];
        ULONG n = 1 + b % 3;
        char hs[40] = "";
        if (!p) { snprintf(v, vn, "pwrite%d:none", i); return; }
        for (ULONG k = 0; k < n; k++) {
            prop_spec(&sp[k], (c >> (3 * k)) & 7);
            prop_val(&pv[k], (d >> (3 * k)) % 7);
        }
        hr = p->lpVtbl->WriteMultiple(p, n, sp, pv, (a & 2) ? 1000 : 2);
        memset(rv, 0, sizeof(rv));
        HRESULT hrd = p->lpVtbl->ReadMultiple(p, n, sp, rv);
        for (ULONG k = 0; k < n; k++) {
            size_t L = strlen(hs);
            snprintf(hs + L, sizeof(hs) - L, "%s%08lX", k ? "," : "", H(SUCCEEDED(hrd) ? prop_hash(&rv[k]) : 0));
        }
        if (SUCCEEDED(hrd)) p_FreePropVariantArray(n, rv);
        HRESULT hc = (a & 4) ? p->lpVtbl->Commit(p, STGC_DEFAULT) : S_FALSE;
        snprintf(v, vn, "pwrite%d:n%lu,s%03lo,v%03lo,first%lu:%08lX|read%08lX:%s|commit%08lX", i, H(n), H(c & 0777),
                 H(d & 0777), H((a & 2) ? 1000 : 2), H(hr), H(hrd), hs, H(hc));
    } else {
        IPropertyStorage *p = S5.ps[i];
        IEnumSTATPROPSTG *en = NULL;
        PROPSPEC sp;
        if (!p) { snprintf(v, vn, "penum%d:none", i); return; }
        prop_spec(&sp, b & 7);
        hr = (c & 1) ? p->lpVtbl->DeleteMultiple(p, 1, &sp) : (c & 2) ? p->lpVtbl->Revert(p) : S_FALSE;
        HRESULT he = p->lpVtbl->Enum(p, &en);
        uint32_t h = 2166136261u;
        int n = 0;
        while (en && n < 32) {
            STATPROPSTG st;
            ULONG got = 0;
            memset(&st, 0, sizeof(st));
            if (en->lpVtbl->Next(en, 1, &st, &got) != S_OK || got != 1) break;
            n++;
            DWORD rec[2];
            rec[0] = st.propid;
            rec[1] = st.vt;
            h = fnv_acc(h, rec, sizeof(rec));
            if (st.lpwstrName) {
                h = fnv_acc(h, st.lpwstrName, wcslen(st.lpwstrName) * sizeof(WCHAR));
                p_CoTaskMemFree(st.lpwstrName);
            }
        }
        if (en) en->lpVtbl->Release(en);
        snprintf(v, vn, "penum%d:%s,s%lu:%08lX|enum%08lX:n%d,h%08lX", i, (c & 1) ? "del" : (c & 2) ? "revert" : "-", H(b & 7), H(hr),
                 H(he), n, H(h));
    }
}

static void fuzz_ole_stg_do(void)
{
    const uint64_t seed = 0x8405C0DE57A90001ULL;
    HMODULE m = LoadLibraryA("ole32.dll");
    LOAD(m, CoInitializeEx); LOAD(m, CoUninitialize); LOAD(m, CoTaskMemFree); LOAD(m, FreePropVariantArray);
    LOAD(m, CreateILockBytesOnHGlobal); LOAD(m, StgCreateDocfileOnILockBytes); LOAD(m, StgOpenStorageOnILockBytes);
    int ok = p_CoInitializeEx && p_CoUninitialize && p_CoTaskMemFree && p_FreePropVariantArray && p_CreateILockBytesOnHGlobal &&
             p_StgCreateDocfileOnILockBytes && p_StgOpenStorageOnILockBytes;
    HRESULT ci = E_FAIL;
    memset(&S5, 0, sizeof(S5));
    S5.par1 = -1;
    if (ok) {
        ci = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        ok = SUCCEEDED(p_CreateILockBytesOnHGlobal(NULL, TRUE, &S5.lb)) && S5.lb;
    }
    if (ok) {
        /* start with a direct-mode root and two property sets so early steps have state to act on */
        ok = SUCCEEDED(p_StgCreateDocfileOnILockBytes(S5.lb, STGM_CREATE | STG_RW_EX, 0, &S5.root)) && S5.root;
        if (ok) {
            S5.ini = 1;
            S5.root->lpVtbl->QueryInterface(S5.root, &SW_IID_PropSetStg, (void **)&S5.pss);
            if (S5.pss) {
                S5.pss->lpVtbl->Create(S5.pss, &kFmt[0], NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | STG_RW_EX, &S5.ps[0]);
                S5.pss->lpVtbl->Create(S5.pss, &kFmt[1], NULL, PROPSETFLAG_NONSIMPLE, STGM_CREATE | STG_RW_EX, &S5.ps[1]);
            }
        }
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.ole_stg_do.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(18), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        ole_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    stg_close_all();
    rel(&S5.lb);
    if (SUCCEEDED(ci)) p_CoUninitialize();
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
    printf("# sweep84_oracle: 5 stateful User32-Dialog-Clipboard/NTDLL-Rtl-String-Path/Kernel32-ThreadPool-Heap/"
           "Advapi32-SID-LSA-SCM/OLE32-Storage-PropertySet fuzzers x 200 steps = 1000 transitions\n");
    fuzz_u32_dlg_clip();
    fuzz_nt_rtl_str();
    fuzz_k32_tp_heap();
    fuzz_adv_svc_lsa();
    fuzz_ole_stg_do();
    fflush(stdout);
    return 0;
}
