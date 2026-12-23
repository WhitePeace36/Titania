/* Wave 1044: Win11 26100 parity for Sweep Packs 83 and 84 (tools/win_probe/sweep8{3,4}_oracle.c):
 *   user32 (MapDialogRect on a plain window, SetDlgItemInt INT_MIN, clipboard synthesized slots kept when a format
 *   is added later), ntdll Rtl strings (InitUnicodeString cap, InitUnicodeStringEx NAME_TOO_LONG, Integer-to-string
 *   overflow keeps Length, bad base zeroes the value, unknown hash algorithm zeroes the hash), LSA (AuditingMode,
 *   lookups without POLICY_LOOKUP_NAMES, private data before the access check, well-known domains first), SCM
 *   (svchost path, RpcSs type and controls, QueryServiceStatusEx denied zeroes the size), OLE storage (empty
 *   storage name, transacted docfile keeps the ILockBytes size, atomic WriteMultiple, VT_BYREF values, deleting
 *   PID_CODEPAGE), comctl32 (trackbar min above max, status bar -1 middle part and SB_SIMPLE, toolbar separator
 *   width, tooltip delete ghost, up-down buddy out of range, list view groups), GDI+ (polygon closing point,
 *   widen with a singular matrix, zero em string, negative region rectangle) and DirectWrite (WRAP keeps a word no
 *   cluster of which fits, height-0 trimming, flow conflicts clear the outputs, empty-line and right-edge hits).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winternl.h>
#include <ntsecapi.h>
#include <commctrl.h>
#include <objbase.h>
#include <propidl.h>
#include <dwrite.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "cc6_ctx.h"

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* ------------------------------------------------------------------ user32 */
static void test_user32(void)
{
    HWND w = CreateWindowW(L"STATIC", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "window");
    RECT r = { 0, 0, 4, 8 };
    SetLastError(0);
    CHECK(!MapDialogRect(w, &r) && GetLastError() == ERROR_WINDOW_NOT_DIALOG, "MapDialogRect(plain window)");
    SetLastError(0);
    CHECK(!MapDialogRect((HWND)(ULONG_PTR)0x7FFF1234, &r) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "MapDialogRect(bad)");
    HWND ed = CreateWindowW(L"EDIT", L"", WS_CHILD, 0, 0, 50, 20, w, (HMENU)100, NULL, NULL);
    WCHAR t[32] = L"x";
    CHECK(SetDlgItemInt(w, 100, 0x80000000u, TRUE) && GetDlgItemTextW(w, 100, t, 32) && !wcscmp(t, L"-0"), "INT_MIN -> '%ls'", t);
    CHECK(SetDlgItemInt(w, 100, 0x80000000u, FALSE) && GetDlgItemTextW(w, 100, t, 32) && !wcscmp(t, L"2147483648"), "unsigned '%ls'", t);
    if (ed) DestroyWindow(ed);
    if (w) DestroyWindow(w);
}

static char fmt_letter(UINT f, UINT priv)
{
    return f == CF_UNICODETEXT ? 'U' : f == CF_LOCALE ? 'L' : f == CF_TEXT ? 'T' : f == CF_OEMTEXT ? 'O' : f == priv ? 'P' : '?';
}
static HGLOBAL glob(const void *p, SIZE_T n)
{
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n);
    void *q = g ? GlobalLock(g) : NULL;
    if (q) { memcpy(q, p, n); GlobalUnlock(g); }
    return g;
}
/* CloseClipboard adds the synthesized formats as slots; a later session that adds a format keeps them */
static void test_clipboard(void)
{
    UINT priv = RegisterClipboardFormatW(L"Wave1044.Private");
    CHECK(priv >= 0xC000, "register");
    if (!OpenClipboard(NULL)) { CHECK(0, "OpenClipboard"); return; }
    CHECK(EmptyClipboard(), "empty");
    CHECK(SetClipboardData(CF_UNICODETEXT, glob(L"hi", 6)) != NULL, "set U");
    CHECK(CountClipboardFormats() == 1, "open: only the stored format %d", CountClipboardFormats());
    CHECK(CloseClipboard(), "close");
    CHECK(OpenClipboard(NULL), "reopen");
    CHECK(SetClipboardData(priv, glob("p", 2)) != NULL, "set P");
    char seq[16] = "";
    int n = 0;
    for (UINT f = 0; n < 15 && (f = EnumClipboardFormats(f)) != 0;) seq[n++] = fmt_letter(f, priv);
    seq[n] = 0;
    CHECK(CountClipboardFormats() == 5 && !strcmp(seq, "ULTOP"), "formats %d '%s'", CountClipboardFormats(), seq);
    HANDLE h = GetClipboardData(CF_TEXT);
    const char *a = h ? (const char *)GlobalLock(h) : NULL;
    CHECK(a && !strcmp(a, "hi"), "the CF_TEXT slot still renders");
    if (a) GlobalUnlock(h);
    CHECK(CloseClipboard(), "close 2");
    if (OpenClipboard(NULL)) { EmptyClipboard(); CloseClipboard(); }
}

/* ------------------------------------------------------------------ ntdll strings */
typedef NTSTATUS (NTAPI *pInitEx)(UNICODE_STRING *, const WCHAR *);
typedef void (NTAPI *pInit)(UNICODE_STRING *, const WCHAR *);
typedef NTSTATUS (NTAPI *pIntToU)(ULONG, ULONG, UNICODE_STRING *);
typedef NTSTATUS (NTAPI *pUToInt)(const UNICODE_STRING *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *pHash)(const UNICODE_STRING *, BOOLEAN, ULONG, ULONG *);
static void test_rtl(void)
{
    pInitEx init_ex = (pInitEx)gp("ntdll.dll", "RtlInitUnicodeStringEx");
    pInit init = (pInit)gp("ntdll.dll", "RtlInitUnicodeString");
    pIntToU i2u = (pIntToU)gp("ntdll.dll", "RtlIntegerToUnicodeString");
    pUToInt u2i = (pUToInt)gp("ntdll.dll", "RtlUnicodeStringToInteger");
    pHash hash = (pHash)gp("ntdll.dll", "RtlHashUnicodeString");
    CHECK(init_ex && init && i2u && u2i && hash, "ntdll exports");
    if (!init_ex || !init || !i2u || !u2i || !hash) return;
    size_t big = 40000;
    WCHAR *s = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (big + 1) * sizeof(WCHAR));
    if (!s) return;
    for (size_t i = 0; i < big; i++) s[i] = L'a';
    s[big] = 0;
    UNICODE_STRING u = { 7, 9, NULL };
    init(&u, s);
    CHECK(u.Length == 0xFFFC && u.MaximumLength == 0xFFFE && u.Buffer == s, "InitUnicodeString cap %u/%u", u.Length, u.MaximumLength);
    u.Length = 7; u.MaximumLength = 9; u.Buffer = NULL;
    CHECK(init_ex(&u, s) == STATUS_NAME_TOO_LONG && u.Length == 0 && u.MaximumLength == 0 && u.Buffer == s, "InitEx too long %u/%u", u.Length, u.MaximumLength);
    CHECK(init_ex(&u, L"ab") == STATUS_SUCCESS && u.Length == 4 && u.MaximumLength == 6, "InitEx ok");
    HeapFree(GetProcessHeap(), 0, s);
    /* the ANSI and UTF-8 Ex siblings: the same empty string on NAME_TOO_LONG */
    typedef NTSTATUS (NTAPI *pInitAEx)(STRING *, const char *);
    static const char *const ansi_ex[] = { "RtlInitStringEx", "RtlInitUTF8StringEx", "RtlInitAnsiStringEx" };
    char *as = (char *)HeapAlloc(GetProcessHeap(), 0, 0x10001);
    for (int k = 0; as && k < 3; k++) {
        pInitAEx f = (pInitAEx)gp("ntdll.dll", ansi_ex[k]);
        if (!f) continue;   /* RtlInitUTF8StringEx: Windows 10 1903+ */
        memset(as, 'a', 0x10000); as[0x10000] = 0;
        STRING st = { 7, 9, NULL };
        CHECK(f(&st, as) == STATUS_NAME_TOO_LONG && st.Length == 0 && st.MaximumLength == 0 && st.Buffer == as, "%s too long %u/%u",
              ansi_ex[k], st.Length, st.MaximumLength);
        CHECK(f(&st, "ab") == STATUS_SUCCESS && st.Length == 2 && st.MaximumLength == 3, "%s ok", ansi_ex[k]);
    }
    if (as) HeapFree(GetProcessHeap(), 0, as);

    WCHAR b[2] = { 0 };
    UNICODE_STRING o = { 2, sizeof b, b };
    CHECK(i2u(12345, 10, &o) == STATUS_BUFFER_OVERFLOW && o.Length == 2, "overflow keeps Length %u", o.Length);
    WCHAR b2[8];
    UNICODE_STRING o2 = { 0, sizeof b2, b2 };
    CHECK(i2u(42, 10, &o2) == STATUS_SUCCESS && o2.Length == 4 && !wcscmp(b2, L"42"), "IntegerToUnicodeString ok");
    ULONG v = 77;
    UNICODE_STRING num = { 4, 6, (WCHAR *)L"12" };
    CHECK(u2i(&num, 5, &v) == STATUS_INVALID_PARAMETER && v == 0, "bad base zeroes %lu", v);
    CHECK(u2i(&num, 10, &v) == STATUS_SUCCESS && v == 12, "base 10");
    ULONG h = 0x1234;
    CHECK(hash(&num, FALSE, 5, &h) == STATUS_INVALID_PARAMETER && h == 0, "unknown hash algorithm zeroes %lx", h);
    CHECK(hash(&num, FALSE, 1, &h) == STATUS_SUCCESS && h != 0, "x65599");
}

/* ------------------------------------------------------------------ LSA, SCM */
static void lsa_us(LSA_UNICODE_STRING *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = u->Length + 2; }
static void test_lsa(void)
{
    LSA_OBJECT_ATTRIBUTES oa;
    LSA_HANDLE pol = NULL, lim = NULL;
    memset(&oa, 0, sizeof oa);
    CHECK(LsaOpenPolicy(NULL, &oa, POLICY_VIEW_AUDIT_INFORMATION | POLICY_LOOKUP_NAMES, &pol) == STATUS_SUCCESS, "open");
    CHECK(LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &lim) == STATUS_SUCCESS, "open limited");
    if (pol) {
        POLICY_AUDIT_EVENTS_INFO *ai = NULL;
        CHECK(LsaQueryInformationPolicy(pol, PolicyAuditEventsInformation, (void **)&ai) == STATUS_SUCCESS && ai && ai->AuditingMode,
              "AuditingMode TRUE by default");
        if (ai) LsaFreeMemory(ai);
        /* the well-known group's domain (NT AUTHORITY) comes before BUILTIN */
        LSA_UNICODE_STRING nm[2];
        lsa_us(&nm[0], L"BUILTIN\\Administrators");
        lsa_us(&nm[1], L"SYSTEM");
        LSA_REFERENCED_DOMAIN_LIST *doms = NULL;
        LSA_TRANSLATED_SID2 *sids = NULL;
        NTSTATUS st = LsaLookupNames2(pol, 0, 2, nm, &doms, &sids);
        CHECK(st == STATUS_SUCCESS && doms && sids && doms->Entries == 2 && sids[1].DomainIndex == 0 && sids[0].DomainIndex == 1,
              "domain order st=%lx", (unsigned long)st);
        if (doms) LsaFreeMemory(doms);
        if (sids) LsaFreeMemory(sids);
    }
    if (lim) {
        LSA_UNICODE_STRING nm;
        lsa_us(&nm, L"SYSTEM");
        LSA_REFERENCED_DOMAIN_LIST *doms = NULL;
        LSA_TRANSLATED_SID2 *sids = NULL;
        CHECK(LsaLookupNames2(lim, 0, 1, &nm, &doms, &sids) == STATUS_INVALID_SERVER_STATE, "lookup without LOOKUP_NAMES");
        if (doms) LsaFreeMemory(doms);
        if (sids) LsaFreeMemory(sids);
        LSA_UNICODE_STRING key, *data = (LSA_UNICODE_STRING *)1;
        lsa_us(&key, L"Wave1044.NoSuchSecret");
        CHECK(LsaRetrievePrivateData(lim, &key, &data) == STATUS_OBJECT_NAME_NOT_FOUND && !data, "missing secret before the access check");
        LsaClose(lim);
    }
    if (pol) LsaClose(pol);
}
static void test_scm(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManager");
    if (!scm) return;
    SC_HANDLE s = OpenServiceW(scm, L"RpcSs", SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    CHECK(s != NULL, "OpenService RpcSs");
    if (s) {
        BYTE buf[4096];
        DWORD need = 0;
        QUERY_SERVICE_CONFIGW *c = (QUERY_SERVICE_CONFIGW *)buf;
        CHECK(QueryServiceConfigW(s, c, sizeof buf, &need) && !_wcsicmp(c->lpBinaryPathName, L"C:\\windows\\system32\\svchost.exe -k rpcss -p"),
              "RpcSs binary '%ls'", c->lpBinaryPathName);
        SERVICE_STATUS_PROCESS sp;
        CHECK(QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need), "status");
        if (sp.dwCurrentState == SERVICE_RUNNING)
            CHECK(sp.dwServiceType == SERVICE_WIN32_SHARE_PROCESS && sp.dwControlsAccepted == 0xC0, "RpcSs type %lx controls %lx",
                  sp.dwServiceType, sp.dwControlsAccepted);
        CloseServiceHandle(s);
    }
    s = OpenServiceW(scm, L"RpcSs", SERVICE_QUERY_CONFIG);
    if (s) {
        SERVICE_STATUS_PROCESS sp;
        DWORD need = 0x5A5A;
        SetLastError(0);
        CHECK(!QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need) && GetLastError() == ERROR_ACCESS_DENIED && need == 0,
              "denied: need %lu", need);
        CloseServiceHandle(s);
    }
    s = OpenServiceW(scm, L"Schedule", SERVICE_QUERY_STATUS);
    CHECK(s != NULL, "OpenService Schedule");
    if (s) {
        SERVICE_STATUS_PROCESS sp;
        DWORD need = 0;
        CHECK(QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need), "Schedule status");
        if (sp.dwCurrentState == SERVICE_RUNNING) CHECK(sp.dwControlsAccepted == 0x12C5, "Schedule controls %lx", sp.dwControlsAccepted);
        CloseServiceHandle(s);
    }
    CloseServiceHandle(scm);
}

/* ------------------------------------------------------------------ OLE storage */
#define RW_EX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)
static const GUID fmtid_w1044 = { 0x9a5c1044, 0x83a4, 0x4c84, { 0x8a, 0x3e, 0x10, 0x44, 0x83, 0x84, 0x00, 0x01 } };
static void test_storage(void)
{
    ILockBytes *lb = NULL;
    IStorage *stg = NULL, *sub = NULL;
    IStream *st = NULL;
    ULARGE_INTEGER sz;
    STATSTG ss;
    sz.QuadPart = 8192;
    /* a transacted create leaves the ILockBytes its size; a direct one truncates it */
    if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK) {
        ILockBytes_SetSize(lb, sz);
        CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &stg) == S_OK, "transacted create");
        CHECK(ILockBytes_Stat(lb, &ss, STATFLAG_NONAME) == S_OK && ss.cbSize.QuadPart == 8192, "kept %lu", (unsigned long)ss.cbSize.QuadPart);
        if (stg) IStorage_Release(stg);
        stg = NULL;
        ILockBytes_Release(lb);
    }
    if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK) {
        ILockBytes_SetSize(lb, sz);
        CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &stg) == S_OK, "direct create");
        CHECK(ILockBytes_Stat(lb, &ss, STATFLAG_NONAME) == S_OK && ss.cbSize.QuadPart < 8192, "truncated %lu", (unsigned long)ss.cbSize.QuadPart);
        if (stg) IStorage_Release(stg);
        stg = NULL;
        ILockBytes_Release(lb);
    }
    if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb) != S_OK || StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &stg) != S_OK) {
        CHECK(0, "docfile");
        if (lb) ILockBytes_Release(lb);
        return;
    }
    /* renaming a missing element to "" is FILENOTFOUND; an empty name is a name: the stream is refused
     * because the storage has it (Windows 11, wave_1044:274) */
    CHECK(IStorage_RenameElement(stg, L"nope", L"") == STG_E_FILENOTFOUND, "RenameElement(missing, '')");
    CHECK(IStorage_CreateStorage(stg, L"", RW_EX | STGM_CREATE, 0, 0, &sub) == S_OK && sub, "CreateStorage('')");
    if (sub) IStorage_Release(sub);
    CHECK(IStorage_CreateStream(stg, L"", RW_EX | STGM_CREATE, 0, 0, &st) == STG_E_FILEALREADYEXISTS, "CreateStream('')");

    IPropertySetStorage *pss = NULL;
    IPropertyStorage *ps = NULL;
    CHECK(IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss) == S_OK && pss, "IPropertySetStorage");
    if (pss && IPropertySetStorage_Create(pss, &fmtid_w1044, NULL, PROPSETFLAG_DEFAULT, RW_EX | STGM_CREATE, &ps) == S_OK && ps) {
        PROPSPEC sp[2];
        PROPVARIANT pv[2], rd[2];
        sp[0].ulKind = sp[1].ulKind = PRSPEC_PROPID;
        sp[0].propid = 2; sp[1].propid = 0;   /* PID_DICTIONARY: not writable */
        PropVariantInit(&pv[0]); PropVariantInit(&pv[1]);
        pv[0].vt = VT_I4; pv[0].lVal = 5;
        pv[1].vt = VT_I4; pv[1].lVal = 6;
        CHECK(IPropertyStorage_WriteMultiple(ps, 2, sp, pv, 3) == STG_E_INVALIDPARAMETER, "bad entry fails the call");
        PropVariantInit(&rd[0]);
        IPropertyStorage_ReadMultiple(ps, 1, sp, rd);
        CHECK(rd[0].vt == VT_EMPTY, "nothing written (vt %u)", rd[0].vt);
        /* VT_BYREF to a number: the value it points at */
        LONG val = 1044;
        pv[0].vt = VT_BYREF | VT_I4; pv[0].plVal = &val;
        CHECK(IPropertyStorage_WriteMultiple(ps, 1, sp, pv, 3) == S_OK, "byref write");
        PropVariantInit(&rd[0]);
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, sp, rd) == S_OK && rd[0].vt == VT_I4 && rd[0].lVal == 1044, "byref read vt %u", rd[0].vt);
        /* PID_CODEPAGE cannot go: S_OK, the code page stays */
        PROPSPEC cp;
        cp.ulKind = PRSPEC_PROPID; cp.propid = 1;
        CHECK(IPropertyStorage_DeleteMultiple(ps, 1, &cp) == S_OK, "delete codepage");
        PropVariantInit(&rd[0]);
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, &cp, rd) == S_OK && rd[0].vt == VT_I2, "codepage stays (vt %u)", rd[0].vt);
        IPropertyStorage_Release(ps);
    }
    /* a non-simple user-defined set opens, and deleting it destroys its storage */
    static const GUID fmtid_user = { 0xd5cdd505, 0x2e9c, 0x101b, { 0x93, 0x97, 0x08, 0x00, 0x2b, 0x2c, 0xf9, 0xae } };
    ps = NULL;
    if (pss && IPropertySetStorage_Create(pss, &fmtid_user, NULL, PROPSETFLAG_NONSIMPLE, RW_EX | STGM_CREATE, &ps) == S_OK && ps) {
        IPropertyStorage_Release(ps);
        ps = NULL;
        CHECK(IPropertySetStorage_Open(pss, &fmtid_user, RW_EX, &ps) == S_OK && ps, "Open(non-simple UserDefined)");
        if (ps) IPropertyStorage_Release(ps);
        CHECK(IPropertySetStorage_Delete(pss, &fmtid_user) == S_OK, "Delete(non-simple UserDefined)");
        ps = NULL;
        CHECK(IPropertySetStorage_Open(pss, &fmtid_user, RW_EX, &ps) == STG_E_FILENOTFOUND, "deleted");
        if (ps) IPropertyStorage_Release(ps);
    } else CHECK(0, "Create(non-simple UserDefined)");
    if (pss) IPropertySetStorage_Release(pss);
    IStorage_Release(stg);
    /* the file with the "" storage opens again */
    stg = NULL; sub = NULL;
    CHECK(StgOpenStorageOnILockBytes(lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg) == S_OK && stg, "reopen");
    if (stg) {
        CHECK(IStorage_OpenStorage(stg, L"", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub) == S_OK && sub, "OpenStorage('')");
        if (sub) IStorage_Release(sub);
        IStorage_Release(stg);
    }
    ILockBytes_Release(lb);
}

/* ------------------------------------------------------------------ comctl32 bars */
static void test_bars(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_BAR_CLASSES | ICC_UPDOWN_CLASS | ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    HWND top = CreateWindowW(L"STATIC", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(top != NULL, "top");

    HWND tk = CreateWindowW(TRACKBAR_CLASSW, L"", WS_CHILD, 0, 0, 100, 30, top, NULL, NULL, NULL);
    if (tk) {
        SendMessageW(tk, TBM_SETRANGE, TRUE, MAKELONG(0, 50));
        SendMessageW(tk, TBM_SETPOS, TRUE, 30);
        SendMessageW(tk, TBM_SETRANGEMIN, TRUE, 103);   /* above the max: the thumb rests at the min */
        CHECK(SendMessageW(tk, TBM_GETPOS, 0, 0) == 103, "trackbar pos %ld", (long)SendMessageW(tk, TBM_GETPOS, 0, 0));
    }

    HWND sb = CreateWindowW(STATUSCLASSNAMEW, L"", WS_CHILD, 0, 0, 0, 0, top, NULL, NULL, NULL);
    if (sb) {
        int parts[3] = { 50, -1, 120 }, got[3] = { 0, 0, 0 };
        CHECK(SendMessageW(sb, SB_SETPARTS, 3, (LPARAM)parts), "SB_SETPARTS");
        CHECK(SendMessageW(sb, SB_GETPARTS, 3, (LPARAM)got) == 3 && got[0] == 50 && got[1] == 50 && got[2] == 120,
              "-1 in the middle takes the previous edge: %d %d %d", got[0], got[1], got[2]);
        CHECK(SendMessageW(sb, SB_SIMPLE, TRUE, 0) == 0 && SendMessageW(sb, SB_SIMPLE, TRUE, 0) == 0 && SendMessageW(sb, SB_ISSIMPLE, 0, 0),
              "SB_SIMPLE returns 0");
    }

    HWND tb = CreateWindowW(TOOLBARCLASSNAMEW, L"", WS_CHILD, 0, 0, 0, 0, top, NULL, NULL, NULL);
    if (tb) {
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        TBBUTTON b, g;
        memset(&b, 0, sizeof b);
        b.iBitmap = -5; b.idCommand = 7; b.fsStyle = BTNS_SEP; b.iString = 3;
        CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&b), "add separator");
        memset(&g, 0x55, sizeof g);
        CHECK(SendMessageW(tb, TB_GETBUTTON, 0, (LPARAM)&g) && g.iBitmap == 8 && g.iString == -1, "separator %d str %ld", g.iBitmap,
              (long)g.iString);
    }

    HWND ud = CreateWindowW(UPDOWN_CLASSW, L"", WS_CHILD | UDS_SETBUDDYINT, 0, 0, 20, 30, top, NULL, NULL, NULL);
    HWND ed = CreateWindowW(L"EDIT", L"", WS_CHILD, 0, 0, 60, 20, top, NULL, NULL, NULL);
    if (ud && ed) {
        SendMessageW(ud, UDM_SETBUDDY, (WPARAM)ed, 0);
        SendMessageW(ud, UDM_SETRANGE32, 0, 100);
        SetWindowTextW(ed, L"500");
        BOOL err = FALSE;
        CHECK(SendMessageW(ud, UDM_GETPOS32, 0, (LPARAM)&err) == 100 && err, "buddy out of range keeps the clamped value");
        SendMessageW(ud, UDM_SETRANGE32, 0, 50);
        CHECK(SendMessageW(ud, UDM_SETPOS32, 0, 10) == 100, "SETPOS32 returns the old position as it was");
    }
    if (top) DestroyWindow(top);
}

/* a deleted tool leaves its fields to the next one added with a shorter TTTOOLINFO (sweep 83 cc_bars: common controls 6) */
static void test_tooltips(void)
{
    CHECK(cc6_begin(), "common controls 6");
    HWND owner = CreateWindowW(L"STATIC", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND tt = CreateWindowW(TOOLTIPS_CLASSW, NULL, WS_POPUP, 0, 0, 0, 0, owner, NULL, NULL, NULL);
    CHECK(owner && tt, "tooltip");
    if (!owner || !tt) { cc6_end(); return; }
    TTTOOLINFOW ti;
    memset(&ti, 0, sizeof ti);
    ti.cbSize = sizeof ti; ti.hwnd = owner; ti.lpszText = (WCHAR *)L"a";
    ti.uId = 1; ti.lParam = 0x11;
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti), "add 1");
    ti.uId = 2; ti.lParam = 0x22;
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti), "add 2");
    ti.uId = 1;
    SendMessageW(tt, TTM_DELTOOLW, 0, (LPARAM)&ti);
    memset(&ti, 0, sizeof ti);
    ti.cbSize = sizeof ti;
    CHECK(SendMessageW(tt, TTM_ENUMTOOLSW, 0, (LPARAM)&ti) && ti.uId == 2, "the last tool moved into the hole (%lu)", (unsigned long)ti.uId);
    CHECK(!SendMessageW(tt, TTM_ENUMTOOLSW, 1, (LPARAM)&ti) && !SendMessageW(tt, TTM_ENUMTOOLSW, 0, 0), "enum past the end / NULL");
    memset(&ti, 0, sizeof ti);
    ti.cbSize = TTTOOLINFOW_V1_SIZE; ti.hwnd = owner; ti.uId = 3; ti.lpszText = (WCHAR *)L"c";
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti), "add 3 (V1)");
    memset(&ti, 0, sizeof ti);
    ti.cbSize = sizeof ti; ti.hwnd = owner; ti.uId = 3;
    CHECK(SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)&ti) && ti.lParam == 0x22, "lParam from the deleted slot %lx", (unsigned long)ti.lParam);
    DestroyWindow(tt);
    DestroyWindow(owner);
    cc6_end();
}

/* ------------------------------------------------------------------ list view groups */
static int CALLBACK grp_cmp(int a, int b, void *d) { (void)d; return a - b; }
static LRESULT lv_insgrp(HWND lv, int id, int at)
{
    LVGROUP g;
    memset(&g, 0, sizeof g);
    g.cbSize = sizeof g; g.mask = LVGF_GROUPID | LVGF_HEADER; g.iGroupId = id; g.pszHeader = (WCHAR *)L"G";
    return SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)at, (LPARAM)&g);
}
static int lv_item_group(HWND lv, int i)
{
    LVITEMW it;
    memset(&it, 0, sizeof it);
    it.mask = LVIF_GROUPID; it.iItem = i; it.iGroupId = -77;
    return SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it) ? it.iGroupId : -77;
}
static void test_listview(void)
{
    HWND lv = CreateWindowW(WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT, 0, 0, 240, 160, NULL, NULL, NULL, NULL);
    CHECK(lv != NULL, "listview");
    if (!lv) return;
    LVCOLUMNW col;
    memset(&col, 0, sizeof col);
    col.mask = LVCF_TEXT | LVCF_WIDTH; col.cx = 100; col.pszText = (WCHAR *)L"Name";
    SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    /* the default metrics: a 12 pixel top border, CLR_NONE borders */
    LVGROUPMETRICS gm;
    memset(&gm, 0, sizeof gm);
    gm.cbSize = sizeof gm; gm.mask = LVGMF_BORDERSIZE | LVGMF_BORDERCOLOR | LVGMF_TEXTCOLOR;
    SendMessageW(lv, LVM_GETGROUPMETRICS, 0, (LPARAM)&gm);
    CHECK(gm.Left == 0 && gm.Top == 12 && gm.Right == 0 && gm.Bottom == 0 && gm.crLeft == CLR_NONE && gm.crHeader == 0, "metrics %u %u %lx",
          gm.Left, gm.Top, (unsigned long)gm.crLeft);
    /* no group list yet: SORTGROUPS fails */
    CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp, 0) == 0, "sort without a group list");
    /* ids in use are taken, I_GROUPIDNONE / I_GROUPIDCALLBACK are not */
    CHECK(lv_insgrp(lv, 2, -1) == 0 && lv_insgrp(lv, 2, -1) == 1 && SendMessageW(lv, LVM_GETGROUPCOUNT, 0, 0) == 2, "duplicate id");
    CHECK(lv_insgrp(lv, I_GROUPIDNONE, -1) == -1 && lv_insgrp(lv, I_GROUPIDCALLBACK, -1) == -1, "reserved ids");
    CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp, 0) == 1, "sort");
    /* items: a group that does not exist fails an insert and is ignored by SETITEM */
    LVITEMW it;
    memset(&it, 0, sizeof it);
    it.mask = LVIF_TEXT | LVIF_GROUPID; it.pszText = (WCHAR *)L"x"; it.iGroupId = 7;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == -1, "insert into a missing group");
    it.iGroupId = I_GROUPIDNONE;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "insert ungrouped");
    it.mask = LVIF_GROUPID; it.iItem = 0; it.iGroupId = 9;
    CHECK(SendMessageW(lv, LVM_SETITEMW, 0, (LPARAM)&it) && lv_item_group(lv, 0) == I_GROUPIDNONE, "SETITEM to a missing group");
    it.iGroupId = 2;
    CHECK(SendMessageW(lv, LVM_SETITEMW, 0, (LPARAM)&it) && lv_item_group(lv, 0) == 2, "SETITEM to a group");
    /* LVM_HITTEST (wParam -1) outside the items: only LVHT_NOWHERE */
    LVHITTESTINFO ht;
    memset(&ht, 0, sizeof ht);
    ht.pt.x = -50; ht.pt.y = -50;
    CHECK(SendMessageW(lv, LVM_HITTEST, (WPARAM)-1, (LPARAM)&ht) == -1 && ht.flags == LVHT_NOWHERE, "hit flags %x", ht.flags);
    memset(&ht, 0, sizeof ht);
    ht.pt.x = -50; ht.pt.y = -50;
    CHECK(SendMessageW(lv, LVM_HITTEST, 0, (LPARAM)&ht) == -1 && (ht.flags & LVHT_ABOVE), "wParam 0 keeps ABOVE %x", ht.flags);
    /* REMOVEALLGROUPS returns 1 and frees the list */
    CHECK(SendMessageW(lv, LVM_REMOVEALLGROUPS, 0, 0) == 1 && SendMessageW(lv, LVM_GETGROUPCOUNT, 0, 0) == 0, "remove all");
    CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp, 0) == 0, "sort after REMOVEALLGROUPS");
    CHECK(lv_insgrp(lv, 1, -1) == 0 && SendMessageW(lv, LVM_REMOVEGROUP, 1, 0) == 0 && SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp, 0) == 1,
          "an emptied (not freed) list sorts");
    DestroyWindow(lv);
}

/* The same in a program without a manifest, version 5.82: there are no groups. Each value: this test on Windows 11 26100
 * (x64 and x86) before it asked for version 6 */
static void test_listview_v5(void)
{
    HWND lv = CreateWindowW(WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT, 0, 0, 240, 160, NULL, NULL, NULL, NULL);
    CHECK(lv != NULL, "listview");
    if (!lv) return;
    LVCOLUMNW col;
    memset(&col, 0, sizeof col);
    col.mask = LVCF_TEXT | LVCF_WIDTH; col.cx = 100; col.pszText = (WCHAR *)L"Name";
    SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    LVGROUPMETRICS gm;
    memset(&gm, 0, sizeof gm);
    gm.cbSize = sizeof gm; gm.mask = LVGMF_BORDERSIZE | LVGMF_BORDERCOLOR | LVGMF_TEXTCOLOR;
    SendMessageW(lv, LVM_GETGROUPMETRICS, 0, (LPARAM)&gm);
    CHECK(gm.Left == 0 && gm.Top == 0 && gm.crLeft == 0, "v5 metrics %u %u %lx", gm.Left, gm.Top, (unsigned long)gm.crLeft);
    CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp, 0) == 0, "v5 sort without a group list");
    CHECK(lv_insgrp(lv, 2, -1) == 0 && lv_insgrp(lv, 2, -1) == 0, "v5 insert group");
    CHECK(lv_insgrp(lv, I_GROUPIDNONE, -1) == 0, "v5 reserved id");
    CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)grp_cmp, 0) == 0, "v5 sort");
    LVITEMW it;
    memset(&it, 0, sizeof it);
    it.mask = LVIF_TEXT | LVIF_GROUPID; it.pszText = (WCHAR *)L"x"; it.iGroupId = 7;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "v5 insert into a missing group");
    it.iGroupId = I_GROUPIDNONE;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "v5 insert ungrouped");
    it.mask = LVIF_GROUPID; it.iItem = 0; it.iGroupId = 9;
    CHECK(SendMessageW(lv, LVM_SETITEMW, 0, (LPARAM)&it) && lv_item_group(lv, 0) == -77, "v5 SETITEM to a missing group");
    it.iGroupId = 2;
    CHECK(SendMessageW(lv, LVM_SETITEMW, 0, (LPARAM)&it) && lv_item_group(lv, 0) == -77, "v5 SETITEM to a group");
    LVHITTESTINFO ht;
    memset(&ht, 0, sizeof ht);
    ht.pt.x = -50; ht.pt.y = -50;
    CHECK(SendMessageW(lv, LVM_HITTEST, (WPARAM)-1, (LPARAM)&ht) == -1 && ht.flags == 0x48 /* LVHT_ABOVE | LVHT_TOLEFT */, "v5 hit flags %x", ht.flags);
    CHECK(SendMessageW(lv, LVM_REMOVEALLGROUPS, 0, 0) == 0, "v5 remove all");
    DestroyWindow(lv);
}

/* ------------------------------------------------------------------ GDI+ (flat API) */
typedef struct { UINT32 ver; void *cb; BOOL nothread, nocodecs; } GPIN;
typedef struct { float X, Y; } GPF;
typedef struct { float X, Y, W, H; } GRF;
#define GPFN(ret, name, args) typedef ret (WINAPI *p_##name) args; p_##name name = (p_##name)gp("gdiplus.dll", #name)
static void test_gdiplus(void)
{
    GPFN(int, GdiplusStartup, (ULONG_PTR *, const GPIN *, void *));
    GPFN(int, GdipCreatePath, (int, void **));
    GPFN(int, GdipDeletePath, (void *));
    GPFN(int, GdipAddPathPolygon, (void *, const GPF *, int));
    GPFN(int, GdipGetPointCount, (void *, int *));
    GPFN(int, GdipCreateMatrix2, (float, float, float, float, float, float, void **));
    GPFN(int, GdipDeleteMatrix, (void *));
    GPFN(int, GdipCreatePen1, (DWORD, float, int, void **));
    GPFN(int, GdipDeletePen, (void *));
    GPFN(int, GdipWidenPath, (void *, void *, void *, float));
    GPFN(int, GdipCreateFontFamilyFromName, (const WCHAR *, void *, void **));
    GPFN(int, GdipDeleteFontFamily, (void *));
    GPFN(int, GdipAddPathString, (void *, const WCHAR *, int, const void *, int, float, const GRF *, const void *));
    GPFN(int, GdipCreateRegion, (void **));
    GPFN(int, GdipDeleteRegion, (void *));
    GPFN(int, GdipCombineRegionRect, (void *, const GRF *, int));
    GPFN(int, GdipGetRegionScansCount, (void *, UINT *, void *));
    if (!GdiplusStartup || !GdipCreatePath || !GdipAddPathPolygon || !GdipGetPointCount || !GdipCreateMatrix2 || !GdipCreatePen1 ||
        !GdipWidenPath || !GdipAddPathString || !GdipCreateRegion || !GdipCombineRegionRect || !GdipGetRegionScansCount) {
        CHECK(0, "gdiplus exports");
        return;
    }
    ULONG_PTR tok = 0;
    GPIN in = { 1, NULL, FALSE, TRUE };
    CHECK(GdiplusStartup(&tok, &in, NULL) == 0, "startup");
    void *p = NULL, *m = NULL, *idm = NULL, *pen = NULL, *rg = NULL;
    int n = -1;
    GdipCreatePath(0, &p);
    /* a closing point equal to the first is dropped */
    static const GPF poly[5] = { { 30, 0 }, { 30, 20 }, { 10, 35 }, { -5, 12 }, { 30, 0 } };
    CHECK(GdipAddPathPolygon(p, poly, 5) == 0 && GdipGetPointCount(p, &n) == 0 && n == 4, "polygon points %d", n);
    CHECK(GdipAddPathPolygon(p, poly, 4) == 0 && GdipGetPointCount(p, &n) == 0 && n == 8, "open polygon points %d", n);
    /* widening with a singular matrix fails and leaves the path */
    GdipCreateMatrix2(1.4f, 0, -0.3f, 0, 0, 3, &m);
    GdipCreateMatrix2(1, 0, 0, 1, 0, 0, &idm);
    GdipCreatePen1(0xFF102030u, 3.0f, 0, &pen);
    CHECK(GdipWidenPath(p, pen, m, 0.25f) == 3 /* OutOfMemory */ && GdipGetPointCount(p, &n) == 0 && n == 8, "singular widen %d", n);
    CHECK(GdipWidenPath(p, pen, idm, 0.25f) == 0 && GdipGetPointCount(p, &n) == 0 && n > 8, "identity widen %d", n);
    /* a zero em size adds nothing */
    void *fam = NULL;
    if (GdipCreateFontFamilyFromName && GdipCreateFontFamilyFromName(L"Arial", NULL, &fam) == 0 && fam) {
        void *sp = NULL;
        GdipCreatePath(0, &sp);
        GRF lay = { 5, 5, 10, 10 };
        CHECK(GdipAddPathString(sp, L"Ab", 2, fam, 1, 0.0f, &lay, NULL) == 0 && GdipGetPointCount(sp, &n) == 0 && n == 0, "em 0 grew %d", n);
        CHECK(GdipAddPathString(sp, L"Ab", 2, fam, 0, 12.0f, &lay, NULL) == 0 && GdipGetPointCount(sp, &n) == 0 && n > 0, "em 12");
        GdipDeletePath(sp);
        GdipDeleteFontFamily(fam);
    }
    /* a negative rectangle combined into a region is normalised, not empty */
    UINT sc = 0x5A5A;
    GdipCreateRegion(&rg);
    GRF neg = { 0, 0, -4, 6 };
    CHECK(GdipCombineRegionRect(rg, &neg, 0 /* Replace */) == 0 && GdipGetRegionScansCount(rg, &sc, idm) == 0 && sc == 1, "neg rect scans %u", sc);
    GdipDeleteRegion(rg);
    GdipDeletePen(pen);
    GdipDeleteMatrix(m);
    GdipDeleteMatrix(idm);
    GdipDeletePath(p);
}

/* ------------------------------------------------------------------ DirectWrite */
static IDWriteTextLayout *dw_layout(IDWriteFactory *f, IDWriteTextFormat *fmt, const WCHAR *s, float w, float h)
{
    IDWriteTextLayout *l = NULL;
    IDWriteFactory_CreateTextLayout(f, s, (UINT32)wcslen(s), fmt, w, h, &l);
    return l;
}
static const GUID iid_dwrite_factory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };   /* IDWriteFactory */
static void test_dwrite(void)
{
    IDWriteFactory *f = NULL;
    IDWriteTextFormat *fmt = NULL;
    if (DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &iid_dwrite_factory, (IUnknown **)&f) != S_OK || !f) { CHECK(0, "factory"); return; }
    if (IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                        16.0f, L"en-us", &fmt) != S_OK) { CHECK(0, "format"); IDWriteFactory_Release(f); return; }
    DWRITE_LINE_METRICS lm[8];
    UINT32 n = 0;
    /* WRAP with character trimming: a word of which not even one cluster fits the width stays whole */
    IDWriteTextLayout *l = dw_layout(f, fmt, L"AV WA To T", 4.0f, 1000.0f);
    if (l) { DWRITE_TRIMMING ct = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 }; IDWriteTextLayout_SetTrimming(l, &ct, NULL); }
    CHECK(l && IDWriteTextLayout_GetLineMetrics(l, lm, 8, &n) == S_OK && n == 4, "narrow lines %u", n);
    /* reading and flow along one axis: the outputs are cleared */
    if (l) {
        BOOL tr = -1, inside = -1;
        DWRITE_HIT_TEST_METRICS hm;
        CHECK(IDWriteTextLayout_SetReadingDirection(l, (DWRITE_READING_DIRECTION)2 /* TOP_TO_BOTTOM */) == S_OK, "reading");
        n = 0x5A5A;
        CHECK(IDWriteTextLayout_GetLineMetrics(l, NULL, 0, &n) == DWRITE_E_FLOWDIRECTIONCONFLICTS && n == 0, "conflict line count %u", n);
        n = 0x5A5A;
        CHECK(IDWriteTextLayout_GetClusterMetrics(l, NULL, 0, &n) == DWRITE_E_FLOWDIRECTIONCONFLICTS && n == 0, "conflict cluster count %u", n);
        CHECK(IDWriteTextLayout_HitTestPoint(l, 1.0f, 1.0f, &tr, &inside, &hm) == DWRITE_E_FLOWDIRECTIONCONFLICTS && !tr && !inside, "conflict hit");
        IDWriteTextLayout_Release(l);
    }
    /* a box of height 0 with trimming: the first line stays whole, the hidden ones report isTrimmed */
    l = dw_layout(f, fmt, L"AV WA To T", 77.5f, 0.0f);
    if (l) {
        DWRITE_TRIMMING tm = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
        IDWriteInlineObject *sign = NULL;
        IDWriteFactory_CreateEllipsisTrimmingSign(f, fmt, &sign);
        IDWriteTextLayout_SetTrimming(l, &tm, sign);
        n = 0;
        CHECK(IDWriteTextLayout_GetLineMetrics(l, lm, 8, &n) == S_OK && n >= 2 && !lm[0].isTrimmed && lm[n - 1].isTrimmed, "height 0 trimming n %u", n);
        if (sign) IDWriteInlineObject_Release(sign);
        IDWriteTextLayout_Release(l);
    }
    /* an empty layout: the point on its empty line is inside and text */
    l = dw_layout(f, fmt, L"", 100.0f, 100.0f);
    if (l) {
        FLOAT x = -1, y = -1;
        BOOL tr = -1, inside = -1;
        DWRITE_HIT_TEST_METRICS hm, hp;
        CHECK(IDWriteTextLayout_HitTestTextPosition(l, 0, FALSE, &x, &y, &hm) == S_OK, "empty pos");
        CHECK(IDWriteTextLayout_HitTestPoint(l, x, y + hm.height / 2, &tr, &inside, &hp) == S_OK && inside && hp.isText && !tr, "empty line hit");
        CHECK(IDWriteTextLayout_HitTestPoint(l, -1.0e4f, -1.0e4f, &tr, &inside, &hp) == S_OK && !inside && hp.isText, "empty line far hit");
        IDWriteTextLayout_Release(l);
    }
    /* the right edge of the last cluster is inside, trailing */
    l = dw_layout(f, fmt, L"abc", 300.0f, 100.0f);
    if (l) {
        FLOAT x = -1, y = -1;
        BOOL tr = -1, inside = -1;
        DWRITE_HIT_TEST_METRICS hm, hp;
        CHECK(IDWriteTextLayout_HitTestTextPosition(l, 3, FALSE, &x, &y, &hm) == S_OK, "end pos");
        CHECK(IDWriteTextLayout_HitTestPoint(l, x, y + hm.height / 2, &tr, &inside, &hp) == S_OK && inside && tr && hp.textPosition == 2,
              "right edge in %d tr %d pos %u", inside, tr, hp.textPosition);
        CHECK(IDWriteTextLayout_HitTestPoint(l, x + 5, y + hm.height / 2, &tr, &inside, &hp) == S_OK && !inside && tr, "past the edge");
        IDWriteTextLayout_Release(l);
    }
    /* the right edge of a line ending in a hard break: before the break, not trailing it */
    l = dw_layout(f, fmt, L"ab\r\ncd", 300.0f, 100.0f);
    if (l) {
        FLOAT x = -1, y = -1;
        BOOL tr = -1, inside = -1;
        DWRITE_HIT_TEST_METRICS hm, hp;
        CHECK(IDWriteTextLayout_HitTestTextPosition(l, 2, FALSE, &x, &y, &hm) == S_OK, "break pos");
        CHECK(IDWriteTextLayout_HitTestPoint(l, x + hm.width, y + hm.height / 2, &tr, &inside, &hp) == S_OK && !tr && hp.textPosition == 2,
              "break edge tr %d pos %u", tr, hp.textPosition);
        IDWriteTextLayout_Release(l);
    }
    IDWriteTextFormat_Release(fmt);
    IDWriteFactory_Release(f);
}

int main(void)
{
    CoInitialize(NULL);
    test_user32();
    test_clipboard();
    test_rtl();
    test_lsa();
    test_scm();
    test_storage();
    test_bars();
    test_tooltips();
    CHECK(cc6_begin(), "common controls 6");   /* groups exist only there: Windows 11 26100, test_listview_v5 */
    test_listview();
    cc6_end();
    test_listview_v5();
    test_gdiplus();
    test_dwrite();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1044 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1044 OK\n");
    return 0;
}
