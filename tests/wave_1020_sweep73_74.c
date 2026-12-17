/* Wave 1020: Windows 11 26100 parity for Sweep Packs 73 and 74 (tools/win_probe/sweep7{3,4}_oracle.c).
 * Every expectation below is a live Win11 26100 observation (x64 and x86) or the model that reproduces all
 * rows of its sweep domain:
 *   - rpc_uuid: a composed string binding escapes ',' in the options and writes the object UUID in lower case;
 *     a binding's protseq is case-sensitive: an unknown ncacn_ one is RPC_S_PROTSEQ_NOT_SUPPORTED, others
 *     (ncadg_*) RPC_S_INVALID_RPC_PROTSEQ.
 *   - shlw_reg_stm: SHReg*USValue defaults only when they fit; a missing machine key is ERROR_FILE_NOT_FOUND
 *     for SHRegDeleteUSValue(BOTH) and SHRegEnumUS*(HKLM); UrlGetPart port of a bracketed IPv6 host.
 *   - nt_atom_ke: RtlPinAtomInAtomTable of atom 0 / an unknown string atom is STATUS_INVALID_HANDLE.
 *   - imm_input: ImmDestroyContext of a used context clears the last error; GetCaretPos after DestroyCaret
 *     keeps the last position; scan code 0x7F is "F16"; a global class clashes with the module's local one;
 *     user32's own system classes (#32770) can be unregistered.
 *   - sip_cat: CryptCATAdminAcquireContext2 takes SHA1/SHA256 only; ReleaseContext ignores its flags.
 *   - user_ctrl: BM_SETCHECK clamps to the highest state; LB/CB_SETCURSEL out of range keeps the selection;
 *     LB_FINDSTRING "" fails; only "\r\n" breaks edit lines; EM_UNDO with nothing to undo; EM_LINEINDEX of a
 *     single-line edit; an inverted scroll range is empty at its minimum, SetScrollRange checks MAXLONG.
 *   - adv_sid_ace: MakeAbsoluteSD keeps the sizes on success; MakeSelfRelativeSD copies a zeroed owner SID.
 *   - ole_propstg: STGM_CREATE replaces a set; Commit of a set opened for reading is STG_E_ACCESSDENIED.
 *   - gdi_xform: CombineTransform of two scales leaves +0 off the diagonal; DPtoLP rounds a half towards the
 *     device origin on a mirrored axis; GetClipBox maps the corners without normalising; OffsetRgn that would
 *     wrap fails.
 *   - k32_res_ver: FormatMessage prints an unknown conversion's letter, reads two insert digits, checks a
 *     "!" format under IGNORE_INSERTS, and wraps after an insert instead of inside it.
 */
#define COBJMACROS
#include <windows.h>
#include <winternl.h>
#include <objbase.h>
#include <propidl.h>
#include <shlwapi.h>
#include <imm.h>
#include <mscat.h>
#include <rpc.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ rpc_uuid */
static void test_rpc(void)
{
    RPC_CSTR s = NULL;
    CHECK(RpcStringBindingComposeA((RPC_CSTR)"12345678-9ABC-DEF0-1234-56789ABCDEF0", NULL, NULL, NULL,
                                   (RPC_CSTR)"opt=1,o2=2", &s) == RPC_S_OK && s &&
          !strcmp((char *)s, "12345678-9abc-def0-1234-56789abcdef0@:[,opt=1\\,o2=2]"), "compose: %s", s ? (char *)s : "-");
    if (s) RpcStringFreeA(&s);
    CHECK(RpcStringBindingComposeA((RPC_CSTR)"00000000-0000-0000-0000-000000000000", (RPC_CSTR)"ncacn_ip_tcp",
                                   (RPC_CSTR)"host", NULL, NULL, &s) == RPC_S_OK && s && !strcmp((char *)s, "ncacn_ip_tcp:host"),
          "nil UUID left out: %s", s ? (char *)s : "-");
    if (s) RpcStringFreeA(&s);
    RPC_BINDING_HANDLE b = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"NCACN_IP_TCP:host", &b) == RPC_S_PROTSEQ_NOT_SUPPORTED, "upper-case protseq");
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncacn_bogus:host", &b) == RPC_S_PROTSEQ_NOT_SUPPORTED, "unknown ncacn_");
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncadg_ip_udp:host", &b) == RPC_S_INVALID_RPC_PROTSEQ, "ncadg_");
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncacn_ip_tcp:host[80]", &b) == RPC_S_OK && b, "valid binding");
    if (b) RpcBindingFree(&b);
}

/* ------------------------------------------------------------------ shlw_reg_stm */
static void test_shreg(void)
{
    static const WCHAR sub[] = L"Software\\TitaniaWave1020";
    HKEY k;
    DWORD one = 1, type, len, data[4];
    BYTE def[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "create key");
    RegSetValueExW(k, L"v", 0, REG_DWORD, (BYTE *)&one, 4);
    RegCloseKey(k);

    /* a default that does not fit is not used: the lookup's own error */
    len = 4;
    CHECK(SHRegGetUSValueW(L"Software\\TitaniaWave1020Missing", L"x", &type, data, &len, FALSE, def, 8) == ERROR_FILE_NOT_FOUND,
          "default too big");
    len = 16;
    memset(data, 0, sizeof data);
    CHECK(SHRegGetUSValueW(L"Software\\TitaniaWave1020Missing", L"x", &type, data, &len, FALSE, def, 8) == 0 && len == 8 &&
          !memcmp(data, def, 8), "default fits: len %lu", len);

    HUSKEY h = NULL;
    CHECK(SHRegOpenUSKeyW(sub, KEY_ALL_ACCESS, NULL, &h, FALSE) == 0 && h, "SHRegOpenUSKeyW");
    if (h) {
        WCHAR name[64];
        DWORD nl = 64;
        CHECK(SHRegEnumUSKeyW(h, 0, name, &nl, SHREGENUM_HKLM) == ERROR_FILE_NOT_FOUND, "enum keys of a missing HKLM side");
        nl = 64;
        CHECK(SHRegEnumUSValueW(h, 0, name, &nl, NULL, NULL, NULL, SHREGENUM_HKLM) == ERROR_FILE_NOT_FOUND,
              "enum values of a missing HKLM side");
        CHECK(SHRegDeleteUSValueW(h, L"v", SHREGDEL_BOTH) == ERROR_FILE_NOT_FOUND, "delete BOTH without HKLM");
        SHRegCloseUSKey(h);
    }
    CHECK(RegGetValueW(HKEY_CURRENT_USER, sub, L"v", RRF_RT_ANY, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND, "HKCU value deleted");
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);

    WCHAR port[16];
    DWORD pl = 16;
    CHECK(UrlGetPartW(L"http://[::1]:80/v6", port, &pl, URL_PART_PORT, 0) == S_OK && !lstrcmpW(port, L"80"), "IPv6 port");
}

/* ------------------------------------------------------------------ nt_atom_ke */
static void test_atoms(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *create)(ULONG, void **) = (void *)GetProcAddress(nt, "RtlCreateAtomTable");
    NTSTATUS (WINAPI *add)(void *, const WCHAR *, USHORT *) = (void *)GetProcAddress(nt, "RtlAddAtomToAtomTable");
    NTSTATUS (WINAPI *pin)(void *, USHORT) = (void *)GetProcAddress(nt, "RtlPinAtomInAtomTable");
    NTSTATUS (WINAPI *destroy)(void *) = (void *)GetProcAddress(nt, "RtlDestroyAtomTable");
    CHECK(create && add && pin && destroy, "atom exports");
    if (!create || !add || !pin || !destroy) return;
    void *t = NULL;
    USHORT a = 0;
    CHECK(create(0, &t) == 0 && t, "RtlCreateAtomTable");
    if (!t) return;
    CHECK(add(t, L"wave1020", &a) == 0 && a >= 0xC000, "add");
    CHECK(pin(t, 0) == (NTSTATUS)0xC0000008, "pin atom 0");
    CHECK(pin(t, 5) == 0, "pin an integer atom");
    CHECK(pin(t, (USHORT)(a + 1)) == (NTSTATUS)0xC0000008, "pin an unknown string atom");
    CHECK(pin(t, a) == 0, "pin a string atom");
    destroy(t);
}

/* ------------------------------------------------------------------ imm_input */
static void test_imm_input(void)
{
    HIMC c = ImmCreateContext();
    CHECK(c != NULL, "ImmCreateContext");
    if (c) {
        ImmGetOpenStatus(c);
        SetLastError(0xdeadbeef);
        CHECK(ImmDestroyContext(c) && GetLastError() == 0, "ImmDestroyContext of a used context clears the error");
    }

    HWND w = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "window");
    POINT pt = { -1, -1 };
    CHECK(CreateCaret(w, NULL, 2, 10) && SetCaretPos(5, 7) && DestroyCaret(), "caret");
    CHECK(GetCaretPos(&pt) && pt.x == 5 && pt.y == 7, "GetCaretPos after DestroyCaret: %ld,%ld", pt.x, pt.y);
    if (w) DestroyWindow(w);

    WCHAR kn[32];
    CHECK(GetKeyNameTextW(0x7F << 16, kn, 32) == 3 && !lstrcmpW(kn, L"F16"), "scan 0x7F");

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1020Cls";
    CHECK(RegisterClassExW(&wc) != 0, "local class");
    wc.style = CS_GLOBALCLASS;
    SetLastError(0);
    CHECK(!RegisterClassExW(&wc) && GetLastError() == ERROR_CLASS_ALREADY_EXISTS, "global over the module's local class");
    CHECK(UnregisterClassW(L"Wave1020Cls", wc.hInstance), "unregister");
}

/* user32's own dialog class goes (last: no dialog after this) */
static void test_unregister_system_class(void)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"#32770";
    CHECK(RegisterClassExW(&wc) != 0, "the module's own #32770");
    CHECK(UnregisterClassW(L"#32770", wc.hInstance), "unregister the module's #32770");
    CHECK(UnregisterClassW(L"#32770", wc.hInstance), "unregister the system #32770");
    SetLastError(0);
    CHECK(!UnregisterClassW(L"#32770", wc.hInstance) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST, "gone");
    WNDCLASSEXW info;
    memset(&info, 0, sizeof info);
    info.cbSize = sizeof info;
    SetLastError(0);
    CHECK(!GetClassInfoExW(NULL, L"#32770", &info) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST, "no system #32770 left");
    SetLastError(0);
    CHECK(!UnregisterClassW(L"ScrollBar", NULL) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST, "ScrollBar is win32k's");
}

/* ------------------------------------------------------------------ sip_cat */
static void test_catadmin(void)
{
    HCATADMIN h = NULL;
    SetLastError(0);
    CHECK(!CryptCATAdminAcquireContext2(&h, NULL, L"MD5", NULL, 0) && GetLastError() == (DWORD)NTE_BAD_ALGID, "MD5");
    SetLastError(0);
    CHECK(!CryptCATAdminAcquireContext2(&h, NULL, L"SHA512", NULL, 0) && GetLastError() == (DWORD)NTE_BAD_ALGID, "SHA512");
    CHECK(CryptCATAdminAcquireContext2(&h, NULL, L"SHA256", NULL, 0) && h, "SHA256");
    if (h) CHECK(CryptCATAdminReleaseContext(h, 1), "release ignores the flags");
}

/* ------------------------------------------------------------------ user_ctrl */
static void test_controls(void)
{
    HWND b3 = CreateWindowExW(0, L"BUTTON", L"", WS_POPUP | BS_AUTO3STATE, 0, 0, 50, 20, NULL, NULL, NULL, NULL);
    HWND b2 = CreateWindowExW(0, L"BUTTON", L"", WS_POPUP | BS_AUTOCHECKBOX, 0, 0, 50, 20, NULL, NULL, NULL, NULL);
    CHECK(b3 && b2, "buttons");
    SendMessageW(b3, BM_SETCHECK, 4, 0);
    CHECK(SendMessageW(b3, BM_GETCHECK, 0, 0) == BST_INDETERMINATE, "3-state 4 -> indeterminate");
    SendMessageW(b2, BM_SETCHECK, 4, 0);
    CHECK(SendMessageW(b2, BM_GETCHECK, 0, 0) == BST_CHECKED, "2-state 4 -> checked");
    DestroyWindow(b3);
    DestroyWindow(b2);

    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(lb != NULL, "listbox");
    for (int i = 0; i < 3; i++) SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"item");
    CHECK(SendMessageW(lb, LB_SETCURSEL, 1, 0) == 1, "LB_SETCURSEL 1");
    CHECK(SendMessageW(lb, LB_SETCURSEL, 5, 0) == LB_ERR && SendMessageW(lb, LB_GETCURSEL, 0, 0) == 1, "out of range keeps it");
    CHECK(SendMessageW(lb, LB_FINDSTRING, (WPARAM)-1, (LPARAM)L"") == LB_ERR, "LB_FINDSTRING \"\"");
    CHECK(SendMessageW(lb, LB_SETCURSEL, (WPARAM)-1, 0) == LB_ERR && SendMessageW(lb, LB_GETCURSEL, 0, 0) == LB_ERR, "-1 clears");
    DestroyWindow(lb);

    HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", WS_POPUP | CBS_DROPDOWN, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(cb != NULL, "combobox");
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"one");
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"two");
    WCHAR t[16];
    CHECK(SendMessageW(cb, CB_SETCURSEL, 0, 0) == 0, "CB_SETCURSEL 0");
    CHECK(SendMessageW(cb, CB_SETCURSEL, 4, 0) == CB_ERR && SendMessageW(cb, CB_GETCURSEL, 0, 0) == 0 &&
          GetWindowTextW(cb, t, 16) == 3 && !lstrcmpW(t, L"one"), "CB out of range keeps selection and text");
    DestroyWindow(cb);

    HWND ml = CreateWindowExW(0, L"EDIT", L"a\nb", WS_POPUP | ES_MULTILINE, 0, 0, 100, 60, NULL, NULL, NULL, NULL);
    HWND sl = CreateWindowExW(0, L"EDIT", L"abc", WS_POPUP, 0, 0, 100, 20, NULL, NULL, NULL, NULL);
    CHECK(ml && sl, "edits");
    CHECK(SendMessageW(ml, EM_GETLINECOUNT, 0, 0) == 1, "a lone \\n is text");
    SetWindowTextW(ml, L"a\r\nb");
    CHECK(SendMessageW(ml, EM_GETLINECOUNT, 0, 0) == 2 && SendMessageW(ml, EM_LINELENGTH, 0, 0) == 1, "\\r\\n breaks");
    CHECK(SendMessageW(ml, EM_UNDO, 0, 0) == FALSE, "multi-line: nothing to undo");
    CHECK(SendMessageW(sl, EM_UNDO, 0, 0) == TRUE, "single-line: TRUE all the same");
    CHECK(SendMessageW(sl, EM_LINEINDEX, 3, 0) == 0, "single-line EM_LINEINDEX");
    DestroyWindow(ml);
    DestroyWindow(sl);

    HWND sw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP | WS_HSCROLL, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(sw != NULL, "scroll window");
    SCROLLINFO si = { sizeof si, SIF_RANGE, 10, 5, 0, 0, 0 };
    SetScrollInfo(sw, SB_HORZ, &si, FALSE);
    int lo = -1, hi = -1;
    CHECK(GetScrollRange(sw, SB_HORZ, &lo, &hi) && lo == 10 && hi == 10, "inverted range: %d..%d", lo, hi);
    SetLastError(0);
    CHECK(!SetScrollRange(sw, SB_HORZ, 10, 5, FALSE) && GetLastError() == ERROR_INVALID_SCROLLBAR_RANGE, "SetScrollRange inverted");
    CHECK(SetScrollRange(sw, SB_HORZ, 0, 100, FALSE), "SetScrollRange valid");
    DestroyWindow(sw);
}

/* ------------------------------------------------------------------ adv_sid_ace */
static void test_sd(void)
{
    SECURITY_DESCRIPTOR sd;
    BYTE zsid[8] = { 0 }, rel[128], abs_[128], own[64];
    DWORD len = 0;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    sd.Owner = zsid;   /* not a valid SID: copied as it is, 8 bytes */
    SetLastError(0);
    CHECK(!MakeSelfRelativeSD(&sd, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 28, "size %lu", len);
    CHECK(MakeSelfRelativeSD(&sd, rel, &len), "zeroed owner");

    BYTE world[SECURITY_MAX_SID_SIZE];
    DWORD wl = sizeof world;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, world, &wl), "world SID");
    sd.Owner = world;
    len = sizeof rel;
    CHECK(MakeSelfRelativeSD(&sd, rel, &len), "self-relative");
    DWORD al = sizeof abs_, dl = 0, sl = 0, ol = sizeof own, gl = 0;
    CHECK(MakeAbsoluteSD(rel, abs_, &al, NULL, &dl, NULL, &sl, own, &ol, NULL, &gl), "MakeAbsoluteSD");
    CHECK(al == sizeof abs_ && ol == sizeof own && !dl && !sl && !gl, "sizes kept on success: %lu %lu", al, ol);
    al = 4;
    SetLastError(0);
    CHECK(!MakeAbsoluteSD(rel, abs_, &al, NULL, &dl, NULL, &sl, own, &ol, NULL, &gl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          al == sizeof(SECURITY_DESCRIPTOR) && ol == 12, "sizes on failure: %lu %lu", al, ol);

    NTSTATUS (WINAPI *to_abs)(void *, void *, DWORD *, void *, DWORD *, void *, DWORD *, void *, DWORD *, void *, DWORD *) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlSelfRelativeToAbsoluteSD");
    CHECK(to_abs != NULL, "RtlSelfRelativeToAbsoluteSD");
    if (to_abs) {
        al = sizeof abs_; ol = sizeof own; dl = sl = gl = 0;
        CHECK(to_abs(rel, abs_, &al, NULL, &dl, NULL, &sl, own, &ol, NULL, &gl) == 0 && al == sizeof abs_ && ol == sizeof own,
              "Rtl sizes kept on success: %lu %lu", al, ol);
    }
}

/* ------------------------------------------------------------------ ole_propstg */
static void test_propset(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"w20", 0, path);
    const DWORD rw = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
    IStorage *stg = NULL;
    IPropertySetStorage *pss = NULL;
    IPropertyStorage *ps = NULL;
    CHECK(StgCreateStorageEx(path, STGM_CREATE | rw, STGFMT_STORAGE, 0, NULL, NULL, &IID_IStorage, (void **)&stg) == S_OK && stg,
          "storage");
    if (!stg) return;
    CHECK(IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss) == S_OK && pss, "IPropertySetStorage");
    if (pss) {
        PROPSPEC sp = { PRSPEC_PROPID, { 2 } };
        PROPVARIANT pv, out;
        PropVariantInit(&pv);
        pv.vt = VT_I4; pv.lVal = 42;
        CHECK(IPropertySetStorage_Create(pss, &FMTID_SummaryInformation, NULL, 0, STGM_CREATE | rw, &ps) == S_OK && ps, "create");
        if (ps) {
            CHECK(IPropertyStorage_WriteMultiple(ps, 1, &sp, &pv, 2) == S_OK && IPropertyStorage_Commit(ps, 0) == S_OK, "write");
            IPropertyStorage_Release(ps); ps = NULL;
        }
        /* STGM_CREATE again: a new, empty set */
        CHECK(IPropertySetStorage_Create(pss, &FMTID_SummaryInformation, NULL, 0, STGM_CREATE | rw, &ps) == S_OK && ps, "recreate");
        if (ps) {
            PropVariantInit(&out);
            CHECK(IPropertyStorage_ReadMultiple(ps, 1, &sp, &out) == S_FALSE && out.vt == VT_EMPTY, "replaced set is empty");
            IPropertyStorage_WriteMultiple(ps, 1, &sp, &pv, 2);
            IPropertyStorage_Commit(ps, 0);
            IPropertyStorage_Release(ps); ps = NULL;
        }
        CHECK(IPropertySetStorage_Open(pss, &FMTID_SummaryInformation, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps) == S_OK && ps, "open read");
        if (ps) {
            CHECK(IPropertyStorage_Commit(ps, 0) == STG_E_ACCESSDENIED, "Commit of a read-only set");
            IPropertyStorage_Release(ps);
        }
        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(stg);
    DeleteFileW(path);
}

/* ------------------------------------------------------------------ gdi_xform */
static DWORD fbits(FLOAT f) { DWORD d; memcpy(&d, &f, 4); return d; }

static void test_gdi(void)
{
    XFORM a = { -1, 0, 0, 1, 16, 0 }, s = { 3, 0, 0, -2, 1.5f, 2.5f }, z = { 0, 0, 0, 0, 0, 0 }, r;
    CHECK(CombineTransform(&r, &a, &s) && r.eM11 == -3 && fbits(r.eM12) == 0 && fbits(r.eM21) == 0 && r.eM22 == -2 &&
          r.eDx == 49.5f && r.eDy == 2.5f, "two scales: +0 off the diagonal (%08lX)", fbits(r.eM12));
    CHECK(CombineTransform(&r, &z, &s) && fbits(r.eM22) == 0x80000000u && fbits(r.eM12) == 0 && r.eDx == 1.5f,
          "0 * -2 keeps its sign on the diagonal");

    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    void *bits = NULL;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -16; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(dc && bm, "memory DC");
    if (!dc || !bm) return;
    HGDIOBJ old = SelectObject(dc, bm);

    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 1, 1, NULL);
    SetViewportExtEx(dc, 10, -2, NULL);
    SetWindowOrgEx(dc, 3, 1, NULL);
    SetViewportOrgEx(dc, 2, 10, NULL);
    POINT p[2] = { { 0, 0 }, { 1, 1 } };
    CHECK(DPtoLP(dc, p, 2) && p[0].x == 3 && p[0].y == 6 && p[1].x == 3 && p[1].y == 5,
          "DPtoLP half on a mirrored axis: (%ld,%ld) (%ld,%ld)", p[0].x, p[0].y, p[1].x, p[1].y);

    SetWindowOrgEx(dc, 30, 10, NULL);
    HRGN rg = CreateRectRgn(7, 9, 9, 11);
    RECT box;
    CHECK(SelectClipRgn(dc, rg) == SIMPLEREGION && GetClipBox(dc, &box) == SIMPLEREGION && box.left == 31 && box.top == 10 &&
          box.right == 31 && box.bottom == 9, "clip box not normalised: %ld,%ld,%ld,%ld", box.left, box.top, box.right, box.bottom);

    SetMapMode(dc, MM_TEXT);
    SetGraphicsMode(dc, GM_ADVANCED);
    XFORM m = { -0.5f, 0, 0, -0.25f, 0, 0 };
    CHECK(SetWorldTransform(dc, &m), "SetWorldTransform");
    SetRectRgn(rg, 10, 10, 19, 19);
    CHECK(SelectClipRgn(dc, rg) == SIMPLEREGION && GetClipBox(dc, &box) == SIMPLEREGION && box.left == -76 && box.top == -40 &&
          box.right == -88 && box.bottom == -64, "mirrored world clip box: %ld,%ld,%ld,%ld", box.left, box.top, box.right, box.bottom);

    CHECK(OffsetRgn(rg, 0x7FFFFFF0, 9) == ERROR, "OffsetRgn that wraps fails");
    CHECK(GetRgnBox(rg, &box) == SIMPLEREGION && box.left == 10 && box.top == 10 && box.right == 19 && box.bottom == 19, "region kept");
    CHECK(OffsetRgn(rg, 5, -5) == SIMPLEREGION && GetRgnBox(rg, &box) && box.left == 15 && box.top == 5, "OffsetRgn valid");
    DeleteObject(rg);
    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ k32_res_ver */
static void test_formatmessage(void)
{
    const DWORD S = FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY;
    WCHAR out[256];
    DWORD_PTR num[1] = { 0x7FFFFFFF }, d[100];
    for (int i = 0; i < 100; i++) d[i] = (DWORD_PTR)L"dflt";
    CHECK(FormatMessageW(S, L"%1!z!", 0, 0, out, 256, (va_list *)num) == 1 && !lstrcmpW(out, L"z"), "unknown conversion");
    CHECK(FormatMessageW(S, L"%100", 0, 0, out, 256, (va_list *)d) == 4 && !lstrcmpW(out, L"dflt"), "%%100: two digits");
    SetLastError(0);
    CHECK(!FormatMessageW(S | FORMAT_MESSAGE_IGNORE_INSERTS, L"%1!", 0, 0, out, 256, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "open !format! under IGNORE_INSERTS");
    CHECK(FormatMessageW(S | FORMAT_MESSAGE_IGNORE_INSERTS, L"%1!d!x", 0, 0, out, 256, NULL) == 6 && !lstrcmpW(out, L"%1!d!x"),
          "closed !format! kept");
    DWORD n = FormatMessageW(S | 20, L"%1!#x!|%1!+d!|%1! d!|%1!-5d!.", 0, 0, out, 256, (va_list *)num);
    CHECK(n == 50 && !lstrcmpW(out, L"0x7fffffff|+2147483647\r\n| 2147483647|2147483647\r\n."), "wrap after inserts: %lu", n);
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_STRING | 20, L"a very long line that exceeds the width", 0, 0, out, 256, NULL) == 41 &&
          !lstrcmpW(out, L"a very long line\r\nthat exceeds the\r\nwidth"), "plain text still wraps at spaces");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_rpc();
    test_shreg();
    test_atoms();
    test_imm_input();
    test_catadmin();
    test_controls();
    test_sd();
    test_propset();
    test_gdi();
    test_formatmessage();
    test_unregister_system_class();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1020 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1020 OK\n");
    return 0;
}
