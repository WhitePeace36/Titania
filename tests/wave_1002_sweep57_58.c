/* Wave 1002: Windows 11 26100 parity for Sweep Packs 57 and 58 (tools/win_probe/sweep5{7,8}_oracle.c).
 * Every expectation below is a live Win11 26100 observation (x64 and x86) or follows from the model that
 * reproduces all sweep rows of its domain:
 *   - ole_moniker: ROT GetObject on a pointer moniker returns its GetDisplayName failure (E_NOTIMPL).
 *   - sh_known: PropVariantToInt32 on a one-element vector converts the element, longer vectors are
 *     TYPE_E_TYPEMISMATCH; KF_FLAG_ALIAS_ONLY is E_INVALIDARG; a virtual folder has no path (E_FAIL);
 *     SHGetKnownFolderIDList ignores KF_FLAG_NOT_PARENT_RELATIVE.
 *   - gdi_xform: SetGraphicsMode(3) sets ERROR_INVALID_PARAMETER; DPtoLP / GetClipBox under a world
 *     transform use a float inverse with a whole-unit translation; a turned clip rectangle is filled like a
 *     polygon and GetClipBox reports it complex; OffsetClipRgn returns the clip region's own type.
 *   - user_dlg: CheckDlgButton without the item is FALSE; listbox index errors set ERROR_INVALID_INDEX;
 *     a dialog whose later control fails leaves last error 0.
 *   - nt_obj_tmr: names inside an unnamed directory; creating over another type's name is a type mismatch;
 *     a Device in the middle of a path is a type mismatch; x86 NO_MORE_ENTRIES ReturnLength 0; a never-set
 *     timer reports a negative remaining time.
 *   - nt_sec_tok: token opens with access 0 are ERROR_ACCESS_DENIED; SetSecurityDescriptorDacl/Sacl set
 *     DEFAULTED only for a present ACL; WoW64 TokenGroupsAndPrivileges asks for the 64-bit size.
 *   - reg_adv: RegNotifyChangeKeyValue filter 0; RegGetValue RRF_ZEROONFAILURE with a missing subkey and
 *     size 0 for a missing value without a buffer; RegCreateKeyEx disposition of a failed nested create.
 *   - rtl_comp: RtlDecompressFragment takes LZNT1 only.
 *   - bcrypt_adv: symmetric key on a hash provider, a key for a plain hash, signing before finalize.
 */
#define COBJMACROS
#include <windows.h>
#include <winternl.h>
#include <objbase.h>
#include <shlobj.h>
#include <propidl.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ ole_moniker */
static void test_rot(void)
{
    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    IUnknown *obj = (IUnknown *)1;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot, "GetRunningObjectTable");
    if (!rot) return;
    CHECK(CreatePointerMoniker((IUnknown *)rot, &mk) == S_OK && mk, "CreatePointerMoniker");
    if (mk) {
        HRESULT hr = IRunningObjectTable_GetObject(rot, mk, &obj);
        CHECK(hr == E_NOTIMPL, "ROT GetObject(pointer moniker) hr=0x%08lx", (unsigned long)hr);
        IMoniker_Release(mk);
    }
    IRunningObjectTable_Release(rot);
}

/* ------------------------------------------------------------------ sh_known */
static const GUID FID_Documents = { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } };
static const GUID FID_System = { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } };
static const GUID FID_Computer = { 0x0AC0837C, 0xBBF8, 0x452A, { 0x85, 0x0D, 0x79, 0xD0, 0x8E, 0x66, 0x7C, 0xA7 } };
static const GUID FID_Bogus = { 0x5157E571, 0x1002, 0x4A11, { 0x9E, 0x57, 0x58, 0x57, 0x00, 0x00, 0x10, 0x02 } };

static void test_known_folders(void)
{
    WCHAR *p = NULL;
    PIDLIST_ABSOLUTE pidl = NULL;
    HRESULT hr = SHGetKnownFolderPath(&FID_Documents, 0x80000000u /* KF_FLAG_ALIAS_ONLY */, NULL, &p);
    CHECK(hr == E_INVALIDARG && !p, "KnownFolderPath(Documents, ALIAS_ONLY) hr=0x%08lx", (unsigned long)hr);
    if (p) { CoTaskMemFree(p); p = NULL; }
    hr = SHGetKnownFolderPath(&FID_System, 0x80000000u, NULL, &p);
    CHECK(hr == E_INVALIDARG, "KnownFolderPath(System, ALIAS_ONLY) hr=0x%08lx", (unsigned long)hr);
    if (p) { CoTaskMemFree(p); p = NULL; }
    hr = SHGetKnownFolderPath(&FID_Computer, 0, NULL, &p);
    CHECK(hr == E_FAIL, "KnownFolderPath(ComputerFolder) hr=0x%08lx", (unsigned long)hr);
    if (p) { CoTaskMemFree(p); p = NULL; }
    hr = SHGetKnownFolderPath(&FID_Documents, 0, NULL, &p);
    CHECK(hr == S_OK && p && *p, "KnownFolderPath(Documents) hr=0x%08lx", (unsigned long)hr);
    if (p) { CoTaskMemFree(p); p = NULL; }

    hr = SHGetKnownFolderIDList(&FID_Documents, 0x80000000u, NULL, &pidl);
    CHECK(hr == E_INVALIDARG && !pidl, "KnownFolderIDList(Documents, ALIAS_ONLY) hr=0x%08lx", (unsigned long)hr);
    if (pidl) { CoTaskMemFree(pidl); pidl = NULL; }
    hr = SHGetKnownFolderIDList(&FID_Bogus, 0x200 /* KF_FLAG_NOT_PARENT_RELATIVE */, NULL, &pidl);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "KnownFolderIDList(bogus, NOT_PARENT_RELATIVE) hr=0x%08lx",
          (unsigned long)hr);
    if (pidl) { CoTaskMemFree(pidl); pidl = NULL; }
    hr = SHGetKnownFolderIDList(&FID_Documents, 0x200, NULL, &pidl);
    CHECK(hr == S_OK && pidl, "KnownFolderIDList(Documents, NOT_PARENT_RELATIVE) hr=0x%08lx", (unsigned long)hr);
    if (pidl) CoTaskMemFree(pidl);
}

static void test_propvariant_vectors(void)
{
    HRESULT (WINAPI *pPropVariantToInt32)(const PROPVARIANT *, LONG *) =
        (void *)GetProcAddress(LoadLibraryA("propsys.dll"), "PropVariantToInt32");
    CHECK(pPropVariantToInt32 != NULL, "PropVariantToInt32 export");
    if (!pPropVariantToInt32) return;
    LONG vals[3] = { 1426, 7, 9 };
    PROPVARIANT pv;
    memset(&pv, 0, sizeof pv);
    pv.vt = VT_VECTOR | VT_I4;
    pv.cal.cElems = 1;
    pv.cal.pElems = vals;
    LONG out = -1;
    HRESULT hr = pPropVariantToInt32(&pv, &out);
    CHECK(hr == S_OK && out == 1426, "one-element I4 vector hr=0x%08lx out=%ld", (unsigned long)hr, out);
    pv.cal.cElems = 3;
    out = -1;
    hr = pPropVariantToInt32(&pv, &out);
    CHECK(hr == (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */, "three-element I4 vector hr=0x%08lx", (unsigned long)hr);
    pv.cal.cElems = 0;
    hr = pPropVariantToInt32(&pv, &out);
    CHECK(hr == (HRESULT)0x80028CA0, "empty I4 vector hr=0x%08lx", (unsigned long)hr);
}

/* ------------------------------------------------------------------ gdi_xform */
static void set_xform(HDC dc, float m11, float m12, float m21, float m22, float dx, float dy)
{
    XFORM x = { m11, m12, m21, m22, dx, dy };
    CHECK(SetWorldTransform(dc, &x), "SetWorldTransform");
}

static void test_gdi_xform(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(64, 64, 1, 32, NULL);
    CHECK(dc && bm, "memory DC");
    if (!dc || !bm) return;
    HGDIOBJ old = SelectObject(dc, bm);

    SetLastError(0);
    CHECK(SetGraphicsMode(dc, 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SetGraphicsMode(3)");
    SetLastError(0);
    CHECK(SetGraphicsMode(NULL, GM_ADVANCED) == 0, "SetGraphicsMode(NULL)");
    CHECK(SetGraphicsMode(dc, GM_ADVANCED) == GM_COMPATIBLE, "SetGraphicsMode(GM_ADVANCED)");

    /* axis-aligned scale with a fractional offset: the inverse's translation is rounded to 0 first */
    set_xform(dc, 2.0f, 0, 0, 3.0f, 0.5f, 0.25f);
    POINT pt[2] = { { 7, 7 }, { -9, 4 } };
    CHECK(DPtoLP(dc, pt, 2), "DPtoLP");
    CHECK(pt[0].x == 4 && pt[0].y == 2 && pt[1].x == -4 && pt[1].y == 1, "DPtoLP scaled: (%ld,%ld) (%ld,%ld)",
          pt[0].x, pt[0].y, pt[1].x, pt[1].y);

    /* a turned rectangle: polygon fill, a complex clip box over all four corners */
    set_xform(dc, 0.75f, 0.5f, -0.5f, 0.75f, 20.0f, 3.0f);
    POINT q[3] = { { 10, 10 }, { 63, 0 }, { -5, 40 } };
    CHECK(DPtoLP(dc, q, 3), "DPtoLP turned");
    CHECK(q[0].x == -5 && q[0].y == 13 && q[1].x == 38 && q[1].y == -29 && q[2].x == 0 && q[2].y == 50,
          "DPtoLP turned: (%ld,%ld) (%ld,%ld) (%ld,%ld)", q[0].x, q[0].y, q[1].x, q[1].y, q[2].x, q[2].y);
    int t = IntersectClipRect(dc, 5, 5, 30, 20);
    CHECK(t == COMPLEXREGION, "IntersectClipRect turned -> %d", t);
    RECT box;
    t = GetClipBox(dc, &box);
    CHECK(t == COMPLEXREGION && box.left == -1 && box.top == -5 && box.right == 37 && box.bottom == 32,
          "GetClipBox turned -> %d (%ld,%ld,%ld,%ld)", t, box.left, box.top, box.right, box.bottom);
    HRGN rgn = CreateRectRgn(0, 0, 0, 0);
    CHECK(GetClipRgn(dc, rgn) == 1, "GetClipRgn");
    RECT dev;
    GetRgnBox(rgn, &dev);
    CHECK(dev.left == 14 && dev.top == 10 && dev.right == 40 && dev.bottom == 33, "device clip (%ld,%ld,%ld,%ld)",
          dev.left, dev.top, dev.right, dev.bottom);
    CHECK(PtInRegion(rgn, 21, 10) && PtInRegion(rgn, 22, 10) && !PtInRegion(rgn, 20, 10) && !PtInRegion(rgn, 23, 10),
          "first row of the turned rectangle is x 21..22");
    DeleteObject(rgn);

    /* OffsetClipRgn: the device delta rounded half away from zero, the clip region's own type */
    t = OffsetClipRgn(dc, 3, -2);
    CHECK(t == COMPLEXREGION, "OffsetClipRgn turned -> %d", t);
    t = GetClipBox(dc, &box);
    CHECK(t == COMPLEXREGION && box.left == 2 && box.top == -7 && box.right == 40 && box.bottom == 30,
          "GetClipBox after offset -> %d (%ld,%ld,%ld,%ld)", t, box.left, box.top, box.right, box.bottom);

    /* identity again: a simple clip moved fully off the surface is still SIMPLEREGION (its own type) */
    ModifyWorldTransform(dc, NULL, MWT_IDENTITY);
    SelectClipRgn(dc, NULL);
    CHECK(IntersectClipRect(dc, 10, 10, 20, 20) == COMPLEXREGION, "IntersectClipRect identity reports complex");
    t = OffsetClipRgn(dc, 200, 0);
    CHECK(t == SIMPLEREGION, "OffsetClipRgn off-surface -> %d", t);
    CHECK(GetClipBox(dc, &box) == NULLREGION, "clip box off-surface is empty");

    /* an empty rectangle (zero height or width) on an unset clip reports COMPLEXREGION on Win11 26100 (classified.tsv) */
    SelectClipRgn(dc, NULL);
    t = IntersectClipRect(dc, 0, 5, 10, 5);
    CHECK(t == COMPLEXREGION, "IntersectClipRect zero height -> %d", t);
    SelectClipRgn(dc, NULL);
    t = IntersectClipRect(dc, 5, 0, 5, 10);
    CHECK(t == COMPLEXREGION, "IntersectClipRect zero width -> %d", t);

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ user_dlg */
#define DLG_CHECK 100
#define DLG_EDIT 101
#define DLG_STATIC 102
#define DLG_LIST 103
#define DLG_TRI 104

static size_t tpl_str(WORD *w, size_t i, const WCHAR *s)
{
    do { w[i++] = (WORD)*s; } while (*s++);
    return i;
}

static size_t tpl_item(WORD *w, size_t i, DWORD style, short x, short y, short cx, short cy, WORD id, WORD atom,
                       const WCHAR *cls, const WCHAR *text)
{
    if (i & 1) w[i++] = 0;
    w[i++] = LOWORD(style | WS_CHILD | WS_VISIBLE); w[i++] = HIWORD(style | WS_CHILD | WS_VISIBLE);
    w[i++] = 0; w[i++] = 0;
    w[i++] = (WORD)x; w[i++] = (WORD)y; w[i++] = (WORD)cx; w[i++] = (WORD)cy;
    w[i++] = id;
    if (cls) i = tpl_str(w, i, cls);
    else { w[i++] = 0xFFFF; w[i++] = atom; }
    i = tpl_str(w, i, text);
    w[i++] = 0;
    return i;
}

/* bad: 0 none, 1 the listbox (4th of 5 controls), 2 the first control */
static void tpl_build(WORD *w, int bad)
{
    size_t i = 0;
    DWORD style = WS_POPUP | DS_SETFONT;
    w[i++] = LOWORD(style); w[i++] = HIWORD(style);
    w[i++] = 0; w[i++] = 0;
    w[i++] = 5;
    w[i++] = 0; w[i++] = 0; w[i++] = 200; w[i++] = 120;
    w[i++] = 0; w[i++] = 0;
    i = tpl_str(w, i, L"Wave1002");
    w[i++] = 8;
    i = tpl_str(w, i, L"MS Shell Dlg");
    i = tpl_item(w, i, BS_AUTOCHECKBOX, 5, 5, 60, 10, DLG_CHECK, 0x0080, bad == 2 ? L"Wave1002NoSuchClass" : NULL, L"Check");
    i = tpl_item(w, i, ES_AUTOHSCROLL | WS_BORDER, 5, 20, 80, 12, DLG_EDIT, 0x0081, NULL, L"");
    i = tpl_item(w, i, SS_LEFT, 5, 35, 80, 10, DLG_STATIC, 0x0082, NULL, L"Static");
    i = tpl_item(w, i, LBS_NOTIFY | WS_VSCROLL, 90, 5, 80, 60, DLG_LIST, 0x0083, bad == 1 ? L"Wave1002NoSuchClass" : NULL, L"");
    i = tpl_item(w, i, BS_AUTO3STATE, 5, 50, 60, 10, DLG_TRI, 0x0080, NULL, L"Tri");
}

static INT_PTR CALLBACK dlgproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    return m == WM_INITDIALOG;
}

static void test_dialogs(void)
{
    static DWORD ok[128], bad_late[128], bad_first[128];
    tpl_build((WORD *)ok, 0);
    tpl_build((WORD *)bad_late, 1);
    tpl_build((WORD *)bad_first, 2);
    HINSTANCE inst = GetModuleHandleW(NULL);

    SetLastError(0);
    HWND d = CreateDialogIndirectParamW(inst, (const DLGTEMPLATE *)bad_late, NULL, dlgproc, 0);
    CHECK(!d && GetLastError() == 0, "dialog with a failing later control: NULL, last error 0");
    if (d) DestroyWindow(d);
    SetLastError(0);
    d = CreateDialogIndirectParamW(inst, (const DLGTEMPLATE *)bad_first, NULL, dlgproc, 0);
    CHECK(!d && GetLastError() == ERROR_CANNOT_FIND_WND_CLASS, "dialog with a failing first control: 1407");
    if (d) DestroyWindow(d);

    SetLastError(0);
    CHECK(!CheckDlgButton(NULL, DLG_CHECK, BST_CHECKED) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "CheckDlgButton(NULL dialog)");
    d = CreateDialogIndirectParamW(inst, (const DLGTEMPLATE *)ok, NULL, dlgproc, 0);
    CHECK(d != NULL, "dialog");
    if (!d) return;
    CHECK(CheckDlgButton(d, DLG_CHECK, BST_CHECKED) && IsDlgButtonChecked(d, DLG_CHECK) == BST_CHECKED, "CheckDlgButton");
    SetLastError(0);
    CHECK(!CheckDlgButton(d, 999, BST_CHECKED) && GetLastError() == ERROR_CONTROL_ID_NOT_FOUND, "CheckDlgButton(no item)");

    /* listbox index errors: LB_ERR with ERROR_INVALID_INDEX */
    CHECK(SendDlgItemMessageW(d, DLG_LIST, LB_ADDSTRING, 0, (LPARAM)L"one") == 0, "LB_ADDSTRING");
    SetLastError(0);
    CHECK(SendDlgItemMessageW(d, DLG_LIST, LB_GETTEXTLEN, 2, 0) == LB_ERR && GetLastError() == ERROR_INVALID_INDEX,
          "LB_GETTEXTLEN(2)");
    WCHAR buf[16];
    SetLastError(0);
    CHECK(SendDlgItemMessageW(d, DLG_LIST, LB_GETTEXT, 3, (LPARAM)buf) == LB_ERR && GetLastError() == ERROR_INVALID_INDEX,
          "LB_GETTEXT(3)");
    SetLastError(0);
    CHECK(SendDlgItemMessageW(d, DLG_LIST, LB_GETITEMDATA, 1, 0) == LB_ERR && GetLastError() == ERROR_INVALID_INDEX,
          "LB_GETITEMDATA(1)");
    CHECK(SendDlgItemMessageW(d, DLG_LIST, LB_GETTEXTLEN, 0, 0) == 3, "LB_GETTEXTLEN(0)");
    DestroyWindow(d);
}

/* ------------------------------------------------------------------ nt_obj_tmr */
typedef NTSTATUS (NTAPI *dir_fn)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *timer_fn)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, int);
typedef NTSTATUS (NTAPI *qtimer_fn)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *qdir_fn)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef NTSTATUS (NTAPI *close_fn)(HANDLE);

static void oa_set(OBJECT_ATTRIBUTES *oa, UNICODE_STRING *us, HANDLE root, const WCHAR *name)
{
    if (name) { us->Buffer = (WCHAR *)name; us->Length = us->MaximumLength = (USHORT)(wcslen(name) * sizeof(WCHAR)); }
    InitializeObjectAttributes(oa, name ? us : NULL, OBJ_CASE_INSENSITIVE, root, NULL);
}

static void test_nt_objects(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    dir_fn pCreateDir = (dir_fn)GetProcAddress(nt, "NtCreateDirectoryObject");
    dir_fn pOpenDir = (dir_fn)GetProcAddress(nt, "NtOpenDirectoryObject");
    timer_fn pCreateTimer = (timer_fn)GetProcAddress(nt, "NtCreateTimer");
    qtimer_fn pQueryTimer = (qtimer_fn)GetProcAddress(nt, "NtQueryTimer");
    qdir_fn pQueryDir = (qdir_fn)GetProcAddress(nt, "NtQueryDirectoryObject");
    close_fn pClose = (close_fn)GetProcAddress(nt, "NtClose");
    CHECK(pCreateDir && pOpenDir && pCreateTimer && pQueryTimer && pQueryDir && pClose, "ntdll exports");
    if (!pCreateDir || !pOpenDir || !pCreateTimer || !pQueryTimer || !pQueryDir || !pClose) return;

    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING us;
    HANDLE root = NULL, h = NULL, h2 = NULL;
    oa_set(&oa, &us, NULL, NULL);
    NTSTATUS st = pCreateDir(&root, 0x000F000F, &oa);
    CHECK(st == 0 && root, "unnamed directory 0x%08lx", (unsigned long)st);
    if (!root) return;

    /* an empty directory: STATUS_NO_MORE_ENTRIES; WoW64 hands back ReturnLength 0, x64 the header size */
    union { ULONG_PTR a; BYTE b[64]; } buf;
    ULONG ctx = 0, ret = 77;
    st = pQueryDir(root, buf.b, 8, TRUE, TRUE, &ctx, &ret);
    CHECK(st == (NTSTATUS)0x8000001A && ret == (sizeof(void *) == 8 ? 32u : 0u), "empty dir query 0x%08lx ret=%lu",
          (unsigned long)st, ret);

    /* names inside the unnamed directory */
    oa_set(&oa, &us, root, L"t1");
    st = pCreateTimer(&h, 0x001F0003, &oa, 0 /* NotificationTimer */);
    CHECK(st == 0 && h, "named timer in an unnamed directory 0x%08lx", (unsigned long)st);
    oa_set(&oa, &us, root, L"T1");
    st = pOpenDir(&h2, 0x3, &oa);
    CHECK(st == (NTSTATUS)0xC0000024, "open the timer's name as a directory 0x%08lx", (unsigned long)st);
    if (st == 0) pClose(h2);
    h2 = NULL;
    st = pCreateDir(&h2, 0x000F000F, &oa);
    CHECK(st == (NTSTATUS)0xC0000024, "create a directory over the timer's name 0x%08lx", (unsigned long)st);
    if (st == 0) pClose(h2);
    h2 = NULL;

    /* a never-set timer: DueTime 0 minus the interrupt time */
    struct { LARGE_INTEGER rem; BOOLEAN state; } tbi;
    memset(&tbi, 0x55, sizeof tbi);
    ret = 0;
    st = pQueryTimer(h, 0, &tbi, sizeof tbi, &ret);
    CHECK(st == 0 && ret == sizeof tbi && tbi.rem.QuadPart < 0 && tbi.state == 0, "never-set timer 0x%08lx rem=%lld",
          (unsigned long)st, (long long)tbi.rem.QuadPart);
    if (h) pClose(h);

    /* a Device in the middle of a path: the I/O parse routine fails a directory open */
    oa_set(&oa, &us, NULL, L"\\Device\\Null\\wave1002");
    st = pOpenDir(&h2, 0x3, &oa);
    CHECK(st == (NTSTATUS)0xC0000024, "directory below \\Device\\Null 0x%08lx", (unsigned long)st);
    if (st == 0) pClose(h2);
    pClose(root);
}

/* ------------------------------------------------------------------ nt_sec_tok */
static void test_tokens(void)
{
    HANDLE t = (HANDLE)1;
    SetLastError(0);
    CHECK(!OpenProcessToken(GetCurrentProcess(), 0, &t) && GetLastError() == ERROR_ACCESS_DENIED, "OpenProcessToken(0)");
    t = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) && t, "OpenProcessToken(TOKEN_QUERY)");

    if (ImpersonateSelf(SecurityImpersonation)) {
        HANDLE tt = NULL;
        SetLastError(0);
        CHECK(!OpenThreadToken(GetCurrentThread(), 0, TRUE, &tt) && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenThreadToken(0)");
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && tt, "OpenThreadToken(TOKEN_QUERY)");
        if (tt) CloseHandle(tt);
        RevertToSelf();
    } else CHECK(0, "ImpersonateSelf");

    if (t) {
        DWORD len1 = 0, len2 = 0;
        CHECK(!GetTokenInformation(t, TokenGroupsAndPrivileges, NULL, 0, &len1) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && len1, "TokenGroupsAndPrivileges size");
        BYTE *b = len1 ? (BYTE *)HeapAlloc(GetProcessHeap(), 0, len1) : NULL;
        if (b) {
            CHECK(GetTokenInformation(t, TokenGroupsAndPrivileges, b, len1, &len2), "TokenGroupsAndPrivileges");
            const TOKEN_GROUPS_AND_PRIVILEGES *g = (const TOKEN_GROUPS_AND_PRIVILEGES *)b;
            /* WoW64 asks for the 64-bit layout: a 16-byte wider header and 8 more bytes per SID_AND_ATTRIBUTES */
            DWORD extra = sizeof(void *) == 8 ? 0 : 16 + 8 * (g->SidCount + g->RestrictedSidCount);
            CHECK(len1 == len2 + extra, "TokenGroupsAndPrivileges len1=%lu len2=%lu", len1, len2);
            HeapFree(GetProcessHeap(), 0, b);
        }
        CloseHandle(t);
    }

    /* the DEFAULTED bit belongs to a present ACL only */
    SECURITY_DESCRIPTOR sd;
    SECURITY_DESCRIPTOR_CONTROL c = 0;
    DWORD rev = 0;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    CHECK(SetSecurityDescriptorDacl(&sd, FALSE, NULL, TRUE), "SetSecurityDescriptorDacl(absent, defaulted)");
    CHECK(SetSecurityDescriptorSacl(&sd, FALSE, NULL, TRUE), "SetSecurityDescriptorSacl(absent, defaulted)");
    GetSecurityDescriptorControl(&sd, &c, &rev);
    CHECK(!(c & (SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_SACL_PRESENT | SE_SACL_DEFAULTED)), "absent ACLs: control %04x", c);
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, TRUE), "SetSecurityDescriptorDacl(present, defaulted)");
    GetSecurityDescriptorControl(&sd, &c, &rev);
    CHECK((c & (SE_DACL_PRESENT | SE_DACL_DEFAULTED)) == (SE_DACL_PRESENT | SE_DACL_DEFAULTED), "present DACL: control %04x", c);
}

/* ------------------------------------------------------------------ reg_adv */
#define W1002_KEY L"Software\\TitaniaWave1002"

static void test_registry(void)
{
    HKEY root = NULL, k = NULL;
    DWORD disp = 0;
    RegDeleteTreeW(HKEY_CURRENT_USER, W1002_KEY);
    RegDeleteKeyW(HKEY_CURRENT_USER, W1002_KEY);
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, W1002_KEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &root, &disp) == 0, "root key");
    if (!root) return;

    /* filter 0: accepted, and a value change does not signal it */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(RegNotifyChangeKeyValue(root, FALSE, 0, ev, TRUE) == ERROR_SUCCESS, "notify filter 0");
    DWORD dv = 5;
    RegSetValueExW(root, L"n", 0, REG_DWORD, (const BYTE *)&dv, sizeof dv);
    CHECK(WaitForSingleObject(ev, 200) == WAIT_TIMEOUT, "filter 0 never fires");
    CHECK(RegNotifyChangeKeyValue(root, FALSE, 0x100, ev, TRUE) == ERROR_INVALID_PARAMETER, "notify bad filter");
    CloseHandle(ev);

    /* RRF_ZEROONFAILURE also when the subkey is missing */
    BYTE data[4];
    DWORD type = 0xFFFF, cb = 2;
    memset(data, 0xCC, sizeof data);
    LONG r = RegGetValueW(root, L"nosuch", L"s", RRF_RT_DWORD | RRF_ZEROONFAILURE, &type, data, &cb);
    CHECK(r == ERROR_FILE_NOT_FOUND && data[0] == 0 && data[1] == 0 && data[2] == 0xCC && cb == 2,
          "zero on failure, missing subkey: %ld %02x%02x%02x cb=%lu", r, data[0], data[1], data[2], cb);
    /* a missing value: size 0 without a buffer, the size kept with one */
    cb = 4;
    r = RegGetValueW(root, NULL, L"nosuch", RRF_RT_ANY, NULL, NULL, &cb);
    CHECK(r == ERROR_FILE_NOT_FOUND && cb == 0, "missing value, no buffer: %ld cb=%lu", r, cb);
    cb = sizeof data;
    r = RegGetValueW(root, NULL, L"nosuch", RRF_RT_ANY, NULL, data, &cb);
    CHECK(r == ERROR_FILE_NOT_FOUND && cb == sizeof data, "missing value, buffer: %ld cb=%lu", r, cb);

    /* a non-volatile key below a volatile one: 1021, the disposition of the opened parent */
    CHECK(RegCreateKeyExW(root, L"v", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, &disp) == 0 &&
          disp == REG_CREATED_NEW_KEY, "volatile key");
    if (k) RegCloseKey(k);
    k = NULL; disp = 0;
    r = RegCreateKeyExW(root, L"v\\w", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp);
    CHECK(r == ERROR_CHILD_MUST_BE_VOLATILE && !k && disp == REG_OPENED_EXISTING_KEY, "nested create: %ld disp=%lu", r, disp);
    disp = 0;
    r = RegCreateKeyExW(root, L"v\\w", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, &disp);
    CHECK(r == 0 && disp == REG_CREATED_NEW_KEY, "volatile nested create: %ld disp=%lu", r, disp);
    if (k) RegCloseKey(k);

    RegCloseKey(root);
    RegDeleteTreeW(HKEY_CURRENT_USER, W1002_KEY);
    RegDeleteKeyW(HKEY_CURRENT_USER, W1002_KEY);
}

/* ------------------------------------------------------------------ rtl_comp */
static void test_rtl_fragment(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (NTAPI *pWs)(USHORT, ULONG *, ULONG *) = (void *)GetProcAddress(nt, "RtlGetCompressionWorkSpaceSize");
    NTSTATUS (NTAPI *pComp)(USHORT, UCHAR *, ULONG, UCHAR *, ULONG, ULONG, ULONG *, void *) =
        (void *)GetProcAddress(nt, "RtlCompressBuffer");
    NTSTATUS (NTAPI *pFrag)(USHORT, UCHAR *, ULONG, UCHAR *, ULONG, ULONG, ULONG *, void *) =
        (void *)GetProcAddress(nt, "RtlDecompressFragment");
    CHECK(pWs && pComp && pFrag, "compression exports");
    if (!pWs || !pComp || !pFrag) return;
    static UCHAR src[8192], cmp[16384], out[4096];
    for (int i = 0; i < (int)sizeof src; i++) src[i] = (UCHAR)("wave1002 sweep "[i % 15] + (i / 512));
    ULONG wc = 0, wd = 0, csz = 0, fsz = 0;
    CHECK(pWs(2, &wc, &wd) == 0, "LZNT1 workspace size");
    void *ws = HeapAlloc(GetProcessHeap(), 0, wc ? wc : 1);
    CHECK(pComp(2, src, sizeof src, cmp, sizeof cmp, 4096, &csz, ws) == 0 && csz, "LZNT1 compress");
    NTSTATUS st = pFrag(2, out, sizeof out, cmp, csz, 4096, &fsz, ws);
    CHECK(st == 0 && fsz == sizeof out && !memcmp(out, src + 4096, sizeof out), "LZNT1 fragment 0x%08lx fsz=%lu",
          (unsigned long)st, fsz);
    st = pFrag(3 /* XPRESS */, out, sizeof out, cmp, csz, 0, &fsz, ws);
    CHECK(st == (NTSTATUS)0xC000025F, "XPRESS fragment 0x%08lx", (unsigned long)st);
    st = pFrag(4 /* XPRESS_HUFF */, out, 100, cmp, csz, 9000, &fsz, ws);
    CHECK(st == (NTSTATUS)0xC000025F, "XPRESS_HUFF fragment 0x%08lx", (unsigned long)st);
    HeapFree(GetProcessHeap(), 0, ws);
}

/* ------------------------------------------------------------------ bcrypt_adv */
static void test_bcrypt(void)
{
    BCRYPT_ALG_HANDLE sha = NULL, ecdsa = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    UCHAR secret[32], hash[32], sig[128];
    memset(secret, 0x5A, sizeof secret);
    memset(hash, 0x33, sizeof hash);
    CHECK(BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0, "SHA256 provider");
    if (sha) {
        NTSTATUS st = BCryptGenerateSymmetricKey(sha, &key, NULL, 0, secret, 16, 0);
        CHECK(st == (NTSTATUS)0xC00000BB && !key, "symmetric key on a hash provider 0x%08lx", (unsigned long)st);
        st = BCryptCreateHash(sha, &hh, NULL, 0, secret, 24, 0);
        CHECK(st == (NTSTATUS)0xC000000D && !hh, "a key for a plain hash 0x%08lx", (unsigned long)st);
        st = BCryptCreateHash(sha, &hh, NULL, 0, NULL, 0, 0);
        CHECK(st == 0 && hh, "plain hash 0x%08lx", (unsigned long)st);
        if (hh) BCryptDestroyHash(hh);
        BCryptCloseAlgorithmProvider(sha, 0);
    }
    CHECK(BCryptOpenAlgorithmProvider(&ecdsa, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) == 0, "ECDSA provider");
    if (ecdsa) {
        ULONG cb = 0;
        CHECK(BCryptGenerateKeyPair(ecdsa, &key, 256, 0) == 0 && key, "ECDSA key pair");
        if (key) {
            NTSTATUS st = BCryptSignHash(key, NULL, hash, sizeof hash, NULL, 0, &cb, 0);
            CHECK(st == (NTSTATUS)0xC000000D, "sign before finalize 0x%08lx", (unsigned long)st);
            CHECK(BCryptFinalizeKeyPair(key, 0) == 0, "finalize");
            st = BCryptSignHash(key, NULL, hash, sizeof hash, NULL, 0, &cb, 0);
            CHECK(st == 0 && cb == 64, "sign size 0x%08lx cb=%lu", (unsigned long)st, cb);
            st = BCryptSignHash(key, NULL, hash, sizeof hash, sig, cb, &cb, 0);
            CHECK(st == 0 && BCryptVerifySignature(key, NULL, hash, sizeof hash, sig, cb, 0) == 0, "sign and verify");
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(ecdsa, 0);
    }
}

int main(void)
{
    CoInitialize(NULL);
    test_rot();
    test_known_folders();
    test_propvariant_vectors();
    test_gdi_xform();
    test_dialogs();
    test_nt_objects();
    test_tokens();
    test_registry();
    test_rtl_fragment();
    test_bcrypt();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1002 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1002 OK\n");
    return 0;
}
