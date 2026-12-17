/* Wave 1036, stub burn-down wave 4: shlwapi / comctl32 / shell32 / uxtheme / oleaut32 exports that were stubs.
 *  1. shlwapi #258-#265: SHRegisterWaitForSingleObject runs its callback, SHUnregisterWait; SHCreateTimerQueue,
 *     SHChangeTimerQueueTimer, SHCancelTimerQueueTimer, SHDeleteTimerQueue; NULL handles fail.
 *  2. shlwapi #186 SHSimulateDrop (DragEnter, then Drop or DragLeave), #190 IUnknown_HandleIRestrict (IRestrict
 *     through IServiceProvider), #195 SHIsExpandableFolder (IQueryInfo flags), #279/#363 SHInvokeDefaultCommand /
 *     SHInvokeCommand (the default item's offset, a string verb, an unreadable verb); objects are released.
 *  3. shlwapi #291/#292 SHMessageBoxCheckExA/W: a suppressed dialog returns iRet; unreadable strings give -1.
 *  4. comctl32 #382 SmoothScrollWindow (scroll function, ScrollWindowEx, wrong dwSize) and #414 MirrorIcon (pixels).
 *  5. oleaut32 SysAddRefString / SysReleaseString: a pinned BSTR survives SysFreeString.
 *  6. shell32: SheGetCurDrive, SheChangeDirExA, SheRemoveQuotesA/W, SheShortenPathA/W, #244 SHInitRestricted,
 *     #714 PathIsTemporaryW, #258/#259 LinkWindow_RegisterClass / UnregisterClass.
 *  7. uxtheme #1 QueryThemeServices, #29 CheckThemeSignature (i386 only), #104 RefreshImmersiveColorPolicyState.
 *  8. i386: every export pops exactly its stdcall arguments.
 * Prints WAVE_1036 OK. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "abi32.h"

#define CMF_DEFAULTONLY_ 1

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static HMODULE shlwapi, comctl32, shell32, uxtheme, oleaut32;
static FARPROC ord(HMODULE m, int n) { return GetProcAddress(m, MAKEINTRESOURCEA(n)); }
static char *noaccess;   /* a PAGE_NOACCESS page: an unreadable guest pointer */

static const GUID iid_unknown = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_service_provider = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const GUID sid_restriction_handler = { 0xd12f26b2, 0xd90a, 0x11d0, { 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } };
static const GUID iid_restrict = { 0xd12f26b1, 0xd90a, 0x11d0, { 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } };
static const GUID iid_query_info = { 0x00021500, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_context_menu = { 0x000214e4, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static BOOL same(const GUID *a, const GUID *b) { return a && !memcmp(a, b, sizeof *a); }

/* ------------------------------------------------------------ mock COM objects (raw vtables) */
typedef struct { void **vtbl; LONG refs; } obj;
static ULONG STDMETHODCALLTYPE o_addref(obj *o) { return InterlockedIncrement(&o->refs); }
static ULONG STDMETHODCALLTYPE o_release(obj *o) { return InterlockedDecrement(&o->refs); }
static HRESULT STDMETHODCALLTYPE o_qi_self(obj *o, const GUID *iid, void **out)
{
    if (same(iid, &iid_unknown)) { *out = o; o_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}

/* IDropTarget: DragEnter sets the effect to enter_effect and returns enter_hr */
static DWORD enter_effect, dt_keys;
static HRESULT enter_hr = S_OK;
static int dt_enters, dt_drops, dt_leaves;
static POINTL dt_pt;
static HRESULT STDMETHODCALLTYPE dt_enter(obj *o, void *d, DWORD k, POINTL p, DWORD *e) { (void)o; (void)d; dt_enters++; dt_keys = k; dt_pt = p; if (SUCCEEDED(enter_hr)) *e = enter_effect; return enter_hr; }
static HRESULT STDMETHODCALLTYPE dt_over(obj *o, DWORD k, POINTL p, DWORD *e) { (void)o; (void)k; (void)p; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_leave(obj *o) { (void)o; dt_leaves++; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_drop(obj *o, void *d, DWORD k, POINTL p, DWORD *e) { (void)o; (void)d; (void)k; (void)p; (void)e; dt_drops++; return S_FALSE; }
static void *dt_vtbl[] = { (void *)o_qi_self, (void *)o_addref, (void *)o_release, (void *)dt_enter, (void *)dt_over, (void *)dt_leave, (void *)dt_drop };
static obj drop_target = { dt_vtbl, 1 };

/* IRestrict and an IServiceProvider that hands it out as SID_SRestrictionHandler */
static DWORD ir_action;
static BOOL ir_guid_ok;
static HRESULT STDMETHODCALLTYPE ir_is(obj *o, const GUID *id, DWORD action, VARIANT *v, DWORD *res) { (void)o; (void)v; ir_guid_ok = same(id, &iid_query_info); ir_action = action; *res = 1 /* RR_DISALLOW */; return S_OK; }
static void *ir_vtbl[] = { (void *)o_qi_self, (void *)o_addref, (void *)o_release, (void *)ir_is };
static obj restrict_obj = { ir_vtbl, 1 };
static HRESULT STDMETHODCALLTYPE sp_qi(obj *o, const GUID *iid, void **out)
{
    if (same(iid, &iid_unknown) || same(iid, &iid_service_provider)) { *out = o; o_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE sp_query(obj *o, const GUID *sid, const GUID *iid, void **out)
{
    (void)o;
    if (same(sid, &sid_restriction_handler) && same(iid, &iid_restrict)) { *out = &restrict_obj; o_addref(&restrict_obj); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static void *sp_vtbl[] = { (void *)sp_qi, (void *)o_addref, (void *)o_release, (void *)sp_query };
static obj provider = { sp_vtbl, 1 };
static void *plain_vtbl[] = { (void *)o_qi_self, (void *)o_addref, (void *)o_release };
static obj plain = { plain_vtbl, 1 };

/* IQueryInfo: GetInfoFlags answers qi_flags */
static DWORD qi_flags;
static HRESULT STDMETHODCALLTYPE qi_tip(obj *o, DWORD f, WCHAR **t) { (void)o; (void)f; *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE qi_getflags(obj *o, DWORD *f) { (void)o; *f = qi_flags; return S_OK; }
static void *qinfo_vtbl[] = { (void *)o_qi_self, (void *)o_addref, (void *)o_release, (void *)qi_tip, (void *)qi_getflags };
static obj query_info = { qinfo_vtbl, 1 };

/* IContextMenu: two items, "open" (idFirst) and "edit" (idFirst + 1, the default); InvokeCommand records the verb */
typedef struct { DWORD cbSize, fMask; HWND hwnd; const char *verb, *params, *dir; int show; DWORD hotkey; HANDLE icon; } ici_t;
static const char *got_verb;
static DWORD got_mask, got_size, cm_flags;
static int invokes;
static HRESULT STDMETHODCALLTYPE cm_query(obj *o, HMENU m, UINT index, UINT first, UINT last, UINT flags)
{
    (void)o; (void)index; (void)last;
    cm_flags = flags;
    AppendMenuA(m, MF_STRING, first, "open");
    AppendMenuA(m, MF_STRING, first + 1, "edit");
    SetMenuDefaultItem(m, first + 1, FALSE);
    return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 2);
}
static HRESULT STDMETHODCALLTYPE cm_invoke(obj *o, ici_t *ici) { (void)o; invokes++; got_size = ici->cbSize; got_mask = ici->fMask; got_verb = ici->verb; return S_OK; }
static HRESULT STDMETHODCALLTYPE cm_string(obj *o, UINT_PTR id, UINT t, UINT *r, char *s, UINT n) { (void)o; (void)id; (void)t; (void)r; (void)s; (void)n; return E_NOTIMPL; }
static void *cm_vtbl[] = { (void *)o_qi_self, (void *)o_addref, (void *)o_release, (void *)cm_query, (void *)cm_invoke, (void *)cm_string };
static obj context_menu = { cm_vtbl, 1 };

/* IShellFolder: only GetUIObjectOf (slot 10) is reached; it hands out IQueryInfo / IContextMenu when enabled */
static BOOL give_query_info, give_context_menu;
static HRESULT STDMETHODCALLTYPE sf_none(obj *o) { (void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sf_uiobject(obj *o, HWND h, UINT n, const void **pidls, const GUID *iid, UINT *r, void **out)
{
    (void)o; (void)h; (void)r;
    *out = NULL;
    if (n != 1 || !pidls || !pidls[0]) return E_INVALIDARG;
    obj *give = same(iid, &iid_query_info) && give_query_info ? &query_info : same(iid, &iid_context_menu) && give_context_menu ? &context_menu : NULL;
    if (!give) return E_NOINTERFACE;
    o_addref(give);
    *out = give;
    return S_OK;
}
static void *sf_vtbl[] = { (void *)o_qi_self, (void *)o_addref, (void *)o_release, (void *)sf_none, (void *)sf_none, (void *)sf_none,
                           (void *)sf_none, (void *)sf_none, (void *)sf_none, (void *)sf_none, (void *)sf_uiobject, (void *)sf_none, (void *)sf_none };
static obj folder = { sf_vtbl, 1 };
static const BYTE child_pidl[] = { 4, 0, 'x', 0, 0, 0 };

/* ------------------------------------------------------------ 1. wait / timer-queue wrappers */
static LONG wait_calls;
static void CALLBACK wait_cb(void *ctx, BOOLEAN timed_out) { (void)timed_out; InterlockedIncrement(&wait_calls); SetEvent((HANDLE)ctx); }
static void CALLBACK timer_cb(void *ctx, BOOLEAN fired) { (void)ctx; (void)fired; }

static void test_timers(void)
{
    HANDLE (WINAPI *reg)(HANDLE, WAITORTIMERCALLBACK, void *, DWORD, const char *, DWORD) = (void *)ord(shlwapi, 258);
    BOOL (WINAPI *unreg)(HANDLE) = (void *)ord(shlwapi, 259);
    HANDLE (WINAPI *create_q)(void) = (void *)ord(shlwapi, 261);
    BOOL (WINAPI *delete_q)(HANDLE) = (void *)ord(shlwapi, 262);
    BOOL (WINAPI *change)(HANDLE, HANDLE, DWORD, DWORD) = (void *)ord(shlwapi, 264);
    BOOL (WINAPI *cancel)(HANDLE, HANDLE) = (void *)ord(shlwapi, 265);
    CHECK(reg && unreg && create_q && delete_q && change && cancel);
    if (!reg || !unreg || !create_q || !delete_q || !change || !cancel) return;

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE w = reg(ev, wait_cb, done, INFINITE, NULL, 0x08 /* TPS_LONGEXECTIME */);
    CHECK(w != NULL);
    if (w) {
        SetEvent(ev);
        CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0);
        CHECK(wait_calls >= 1);
        CHECK(unreg(w));
    }
    CHECK(reg(ev, NULL, NULL, INFINITE, NULL, 0) == NULL);   /* no callback */
    SetLastError(0);
    CHECK(!unreg(NULL));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);

    HANDLE q = create_q();
    CHECK(q != NULL);
    HANDLE t = NULL;
    CHECK(q && CreateTimerQueueTimer(&t, q, timer_cb, NULL, 60000, 0, 0));
    if (t) {
        CHECK(change(q, t, 50000, 0));
        CHECK(cancel(q, t));
    }
    SetLastError(0);
    CHECK(!change(q, NULL, 1, 0));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!cancel(q, NULL));
    if (q) CHECK(delete_q(q));
    SetLastError(0);
    CHECK(!delete_q(NULL));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    CloseHandle(done);
}

/* ------------------------------------------------------------ 2. shlwapi COM helpers */
static void test_com_helpers(void)
{
    HRESULT (WINAPI *sim_drop)(void *, void *, DWORD, POINTL *, DWORD *) = (void *)ord(shlwapi, 186);
    HRESULT (WINAPI *irestrict)(void *, const GUID *, DWORD, VARIANT *, DWORD *) = (void *)ord(shlwapi, 190);
    HRESULT (WINAPI *expandable)(void *, const void *) = (void *)ord(shlwapi, 195);
    HRESULT (WINAPI *invoke_default)(HWND, void *, const void *) = (void *)ord(shlwapi, 279);
    HRESULT (WINAPI *invoke)(HWND, void *, const void *, const char *) = (void *)ord(shlwapi, 363);
    CHECK(sim_drop && irestrict && expandable && invoke_default && invoke);
    if (!sim_drop || !irestrict || !expandable || !invoke_default || !invoke) return;

    /* SHSimulateDrop: accepted -> Drop's HRESULT (S_FALSE here); refused -> DragLeave, S_FALSE;
     * failed DragEnter -> returns DragEnter's HRESULT without calling Drop or DragLeave */
    POINTL pt = { 3, 4 };
    DWORD eff = DROPEFFECT_COPY;
    enter_hr = S_OK;
    enter_effect = DROPEFFECT_COPY;
    CHECK(sim_drop(&drop_target, NULL, MK_LBUTTON, &pt, &eff) == S_FALSE);
    CHECK(dt_enters == 1 && dt_drops == 1 && dt_leaves == 0 && dt_keys == MK_LBUTTON && dt_pt.x == 3 && dt_pt.y == 4);
    enter_effect = DROPEFFECT_NONE;
    CHECK(sim_drop(&drop_target, NULL, 0, NULL, NULL) == S_FALSE);
    CHECK(dt_enters == 2 && dt_drops == 1 && dt_leaves == 1 && dt_pt.x == 0 && dt_pt.y == 0);
    enter_hr = E_FAIL;
    enter_effect = DROPEFFECT_COPY;
    CHECK(sim_drop(&drop_target, NULL, 0, NULL, NULL) == E_FAIL);
    CHECK(dt_enters == 3 && dt_drops == 1 && dt_leaves == 1);
    enter_hr = S_OK;
    CHECK(sim_drop(NULL, NULL, 0, NULL, NULL) == E_INVALIDARG);
    CHECK(sim_drop(&drop_target, NULL, 0, (POINTL *)noaccess, NULL) == E_INVALIDARG);   /* unreadable point: no calls */
    CHECK(dt_enters == 3);

    /* IUnknown_HandleIRestrict */
    DWORD res = 0;
    CHECK(irestrict(&provider, &iid_query_info, 7, NULL, &res) == S_OK);
    CHECK(res == 1 && ir_action == 7 && ir_guid_ok);
    CHECK(restrict_obj.refs == 1 && provider.refs == 1);
    res = 0xdead;
    CHECK(FAILED(irestrict(&plain, &iid_query_info, 7, NULL, &res)));
    CHECK(plain.refs == 1);
    CHECK(irestrict(NULL, &iid_query_info, 7, NULL, &res) == E_INVALIDARG);
    CHECK(irestrict(&provider, &iid_query_info, 7, NULL, NULL) == E_INVALIDARG);

    /* SHIsExpandableFolder */
    CHECK(expandable(NULL, child_pidl) == E_INVALIDARG);
    CHECK(expandable(&folder, NULL) == E_INVALIDARG);
    give_query_info = FALSE;
    CHECK(expandable(&folder, child_pidl) == S_FALSE);
    give_query_info = TRUE;
    qi_flags = 2;
    CHECK(expandable(&folder, child_pidl) == S_OK);
    qi_flags = 1;
    CHECK(expandable(&folder, child_pidl) == S_FALSE);
    CHECK(query_info.refs == 1);

    /* SHInvokeDefaultCommand / SHInvokeCommand */
    CHECK(invoke_default(NULL, NULL, child_pidl) == E_FAIL);
    give_context_menu = FALSE;
    CHECK(invoke_default(NULL, &folder, child_pidl) == E_NOINTERFACE);
    give_context_menu = TRUE;
    CHECK(invoke_default(NULL, &folder, child_pidl) == S_OK);
    CHECK(invokes == 1 && got_verb == MAKEINTRESOURCEA(1) && got_size == sizeof(ici_t) && (cm_flags & CMF_DEFAULTONLY_));
    CHECK(invoke(NULL, &folder, child_pidl, "open") == S_OK);
    CHECK(invokes == 2 && got_verb && !IsBadReadPtr(got_verb, 5) && !strcmp(got_verb, "open") && !(cm_flags & CMF_DEFAULTONLY_));
    CHECK(invoke(NULL, &folder, child_pidl, MAKEINTRESOURCEA(0)) == S_OK);   /* NULL: the default item */
    CHECK(invokes == 3 && got_verb == MAKEINTRESOURCEA(1));
    CHECK(invoke(NULL, &folder, child_pidl, noaccess) == E_INVALIDARG);
    CHECK(invokes == 3);
    CHECK(context_menu.refs == 1 && folder.refs == 1);
}

/* ------------------------------------------------------------ 3. SHMessageBoxCheckExA/W */
static void test_msgbox_check_ex(void)
{
    INT_PTR (WINAPI *exa)(HWND, HINSTANCE, const char *, DLGPROC, LPARAM, INT_PTR, const char *) = (void *)ord(shlwapi, 291);
    INT_PTR (WINAPI *exw)(HWND, HINSTANCE, const WCHAR *, DLGPROC, LPARAM, INT_PTR, const WCHAR *) = (void *)ord(shlwapi, 292);
    CHECK(exa && exw);
    if (!exa || !exw) return;
    static const WCHAR key[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\LowRegistry\\DontShowMeThisDialogAgain";
    CHECK(RegSetKeyValueW(HKEY_CURRENT_USER, key, L"wave1036", REG_SZ, L"NO", 6) == ERROR_SUCCESS);
    CHECK(exw(NULL, NULL, L"NoSuchTemplate", NULL, 0, 77, L"wave1036") == 77);
    CHECK(exa(NULL, NULL, "NoSuchTemplate", NULL, 0, 78, "wave1036") == 78);
    CHECK(exw(NULL, NULL, MAKEINTRESOURCEW(5), NULL, 0, 79, L"wave1036") == 79);
    HKEY k;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegDeleteValueW(k, L"wave1036"); RegCloseKey(k); }
    /* unreadable strings: no dialog, -1 */
    CHECK(exw(NULL, NULL, L"x", NULL, 0, 77, (const WCHAR *)noaccess) == -1);
    CHECK(exw(NULL, NULL, (const WCHAR *)noaccess, NULL, 0, 77, L"wave1036") == -1);
    CHECK(exa(NULL, NULL, "x", NULL, 0, 77, noaccess) == -1);
    CHECK(exw(NULL, NULL, L"x", NULL, 0, 77, MAKEINTRESOURCEW(5)) == -1);   /* a resource ID is no value name */
    CHECK(exa(NULL, NULL, "x", NULL, 0, 77, MAKEINTRESOURCEA(5)) == -1);
}

/* ------------------------------------------------------------ 4. comctl32 */
typedef int (CALLBACK *scrollproc_t)(HWND, int, int, const RECT *, const RECT *, HRGN, RECT *, UINT);
typedef struct {
    DWORD dwSize, x2; HWND hwnd; int dx, dy; const RECT *scroll, *clip; HRGN hrgnupdate; RECT *update;
    DWORD flags, stepinterval, dx_step, dy_step; scrollproc_t scrollfun;
} smoothscroll_t;
static HWND sp_hwnd;
static int sp_dx, sp_dy, sp_calls;
static UINT sp_flags;
static RECT sp_upd;
static int CALLBACK my_scroll(HWND h, int dx, int dy, const RECT *s, const RECT *c, HRGN r, RECT *upd, UINT f)
{
    (void)s; (void)c; (void)r;
    sp_calls++; sp_hwnd = h; sp_dx = dx; sp_dy = dy; sp_flags = f; sp_upd = *upd;
    return 42;
}

static DWORD pixel(HBITMAP bmp, int x, int y, int w, int h)
{
    DWORD px[64] = { 0 };
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    HDC dc = CreateCompatibleDC(NULL);
    int n = GetDIBits(dc, bmp, 0, h, px, &bi, DIB_RGB_COLORS);
    DeleteDC(dc);
    return n == h ? px[y * w + x] & 0xFFFFFF : 0xFFFFFFFF;
}

static void test_comctl32(void)
{
    BOOL (WINAPI *smooth)(const smoothscroll_t *) = (void *)ord(comctl32, 382);
    BOOL (WINAPI *mirror)(HICON *, HICON *) = (void *)ord(comctl32, 414);
    CHECK(smooth && mirror);
    if (!smooth || !mirror) return;

    smoothscroll_t s = { sizeof s, 1, (HWND)(ULONG_PTR)0x1234, 3, -5, NULL, NULL, NULL, NULL, SW_INVALIDATE | 0x20000, 0, 0, 0, my_scroll };
    RECT upd = { 9, 9, 9, 9 };
    s.update = &upd;
    CHECK(smooth(&s) == 42);
    CHECK(sp_calls == 1 && sp_hwnd == s.hwnd && sp_dx == 3 && sp_dy == -5 && sp_flags == SW_INVALIDATE);
    CHECK(sp_upd.left == 0 && sp_upd.top == 0 && sp_upd.right == 0 && sp_upd.bottom == 0);
    s.dwSize = sizeof s - 4;
    CHECK(!smooth(&s));
    CHECK(sp_calls == 1);
    CHECK(!smooth(NULL));

    HWND w = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL);
    if (w) {
        RECT r1, r2;
        smoothscroll_t d = { sizeof d, 0, w, 0, 4, NULL, NULL, NULL, &r1, 0, 0, 0, 0, NULL };
        int want = ScrollWindowEx(w, 0, -4, NULL, NULL, NULL, &r2, 0);   /* the same window state: the same region type */
        CHECK(smooth(&d) == want);
        CHECK(sp_calls == 1);
        DestroyWindow(w);
    }

    /* MirrorIcon: a 4x4 icon whose left column is red comes back with it on the right */
    DWORD bits[16];
    for (int i = 0; i < 16; i++) bits[i] = (i % 4 == 0) ? 0xFFFF0000 : 0xFF0000FF;
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 4, -4, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    void *dib_bits = NULL;
    HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    HBITMAP mask = CreateBitmap(4, 4, 1, 1, NULL);
    CHECK(color && mask && dib_bits);
    if (!color || !mask || !dib_bits) return;
    memcpy(dib_bits, bits, sizeof bits);
    ICONINFO ii = { TRUE, 0, 0, mask, color };
    HICON icon = CreateIconIndirect(&ii), before = icon;
    DeleteObject(color);
    DeleteObject(mask);
    CHECK(icon != NULL);
    if (!icon) return;
    CHECK(mirror(&icon, NULL));
    CHECK(icon != NULL && icon != before);
    ICONINFO got = { 0 };
    CHECK(GetIconInfo(icon, &got));
    if (got.hbmColor) {
        CHECK(pixel(got.hbmColor, 0, 0, 4, 4) == 0x0000FF);
        CHECK(pixel(got.hbmColor, 3, 0, 4, 4) == 0xFF0000);
        CHECK(pixel(got.hbmColor, 3, 3, 4, 4) == 0xFF0000);
        DeleteObject(got.hbmColor);
    }
    if (got.hbmMask) DeleteObject(got.hbmMask);
    HICON large = icon;
    CHECK(mirror(NULL, &large));   /* mirrored back */
    CHECK(large != NULL && large != icon);
    if (GetIconInfo(large, &got)) {
        CHECK(pixel(got.hbmColor, 0, 0, 4, 4) == 0xFF0000);
        DeleteObject(got.hbmColor);
        DeleteObject(got.hbmMask);
    }
    DestroyIcon(large);
    CHECK(mirror(NULL, NULL));   /* Win11 26100: always TRUE */
    HICON bad = NULL;
    CHECK(mirror(&bad, NULL) && bad == NULL);
}

/* ------------------------------------------------------------ 5. oleaut32 */
static void test_bstr_pin(void)
{
    HRESULT (WINAPI *addref)(BSTR) = (void *)GetProcAddress(oleaut32, "SysAddRefString");
    void (WINAPI *release)(BSTR) = (void *)GetProcAddress(oleaut32, "SysReleaseString");
    CHECK(addref && release);
    if (!addref || !release) return;
    CHECK(addref(NULL) == E_INVALIDARG);
    release(NULL);
    BSTR s = SysAllocString(L"pinned");
    CHECK(s != NULL);
    if (!s) return;
    CHECK(addref(s) == S_OK);
    CHECK(addref(s) == S_OK);
    SysFreeString(s);   /* deferred: still pinned twice */
    CHECK(!wcscmp(s, L"pinned") && SysStringLen(s) == 6);
    release(s);
    CHECK(!wcscmp(s, L"pinned"));
    release(s);   /* the last pin goes: the deferred free runs now */
    BSTR t = SysAllocString(L"plain");
    release(t);   /* never pinned: nothing happens */
    CHECK(t && !wcscmp(t, L"plain"));
    SysFreeString(t);
}

/* ------------------------------------------------------------ 6. shell32 */
static void test_shell32(void)
{
    int (WINAPI *get_drive)(void) = (void *)GetProcAddress(shell32, "SheGetCurDrive");
    DWORD (WINAPI *chdir_ex)(char *) = (void *)GetProcAddress(shell32, "SheChangeDirExA");
    WCHAR *(WINAPI *unquote_w)(WCHAR *) = (void *)GetProcAddress(shell32, "SheRemoveQuotesW");
    char *(WINAPI *unquote_a)(char *) = (void *)GetProcAddress(shell32, "SheRemoveQuotesA");
    BOOL (WINAPI *shorten_w)(WCHAR *, BOOL) = (void *)GetProcAddress(shell32, "SheShortenPathW");
    BOOL (WINAPI *shorten_a)(char *, BOOL) = (void *)GetProcAddress(shell32, "SheShortenPathA");
    BOOL (WINAPI *init_restricted)(const void *, const WCHAR *) = (void *)ord(shell32, 244);
    BOOL (WINAPI *is_temp)(const WCHAR *) = (void *)ord(shell32, 714);
    BOOL (WINAPI *link_reg)(void) = (void *)ord(shell32, 258);
    BOOL (WINAPI *link_unreg)(void) = (void *)ord(shell32, 259);
    CHECK(get_drive && chdir_ex && unquote_w && unquote_a && shorten_w && shorten_a && init_restricted && is_temp && link_reg && link_unreg);
    if (!get_drive || !chdir_ex || !unquote_w || !unquote_a || !shorten_w || !shorten_a || !init_restricted || !is_temp || !link_reg || !link_unreg) return;

    WCHAR cwd[MAX_PATH], tmp[MAX_PATH];
    char tmpa[MAX_PATH], now[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    CHECK(get_drive() == (cwd[1] == ':' ? towupper(cwd[0]) - 'A' : -1));

    GetTempPathW(MAX_PATH, tmp);
    GetTempPathA(MAX_PATH, tmpa);
    CHECK(chdir_ex(tmpa) == 0);
    GetCurrentDirectoryA(MAX_PATH, now);
    CHECK(!_strnicmp(now, tmpa, strlen(now)));
    CHECK(chdir_ex((char *)"Q:\\wave1036\\no\\such\\dir") != 0);
    SetCurrentDirectoryW(cwd);

    WCHAR qw[] = L"\"a b\" c";
    CHECK(unquote_w(qw) == qw && !wcscmp(qw, L"a b"));
    WCHAR nq[] = L"plain";
    CHECK(unquote_w(nq) == nq && !wcscmp(nq, L"plain"));
    char qa[] = "\"open";
    CHECK(unquote_a(qa) == qa && !strcmp(qa, "open"));
    CHECK(unquote_w(NULL) == NULL);

    WCHAR file[MAX_PATH], buf[MAX_PATH], want[MAX_PATH];
    swprintf(file, MAX_PATH, L"%lswave1036 long file name.txt", tmp);
    HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CloseHandle(f);
    wcscpy(buf, file);
    CHECK(GetShortPathNameW(file, want, MAX_PATH) > 0);
    CHECK(shorten_w(buf, TRUE) && !wcscmp(buf, want));
    CHECK(shorten_w(buf, FALSE));
    WCHAR lng[MAX_PATH];
    CHECK(GetLongPathNameW(want, lng, MAX_PATH) > 0 && !wcscmp(buf, lng));
    char bufa[MAX_PATH];
    CHECK(WideCharToMultiByte(CP_ACP, 0, file, -1, bufa, MAX_PATH, NULL, NULL) > 0);
    CHECK(shorten_a(bufa, TRUE) && shorten_a(bufa, FALSE) && GetFileAttributesA(bufa) != INVALID_FILE_ATTRIBUTES);
    WCHAR missing[MAX_PATH];
    swprintf(missing, MAX_PATH, L"%lswave1036 no such file.txt", tmp);
    CHECK(!shorten_w(missing, TRUE));
    CHECK(!shorten_w(NULL, TRUE));
    CHECK(!shorten_a(NULL, FALSE));

    CHECK(is_temp(file));
    CHECK(is_temp(missing));   /* under the temporary directory, existing or not */
    DeleteFileW(file);
    CHECK(!is_temp(L"Q:\\wave1036\\not\\temp.txt"));
    CHECK(!is_temp(NULL));
    CHECK(!is_temp(L""));

    CHECK(init_restricted(NULL, NULL));
    CHECK(init_restricted(NULL, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies"));
    CHECK(init_restricted(NULL, L"policy"));
    CHECK(!init_restricted(NULL, L"Software\\Wave1036"));

    WNDCLASSEXW wc = { sizeof wc };
    CHECK(link_reg());
    CHECK(GetClassInfoExW(NULL, L"Link Window", &wc));
    CHECK(link_reg());   /* already there: TRUE */
    CHECK(link_unreg());
    CHECK(!link_unreg());
}

/* ------------------------------------------------------------ 7. uxtheme */
static void test_uxtheme(void)
{
    DWORD (WINAPI *services)(void) = (void *)ord(uxtheme, 1);
    HRESULT (WINAPI *signature)(const WCHAR *) = (void *)ord(uxtheme, 29);
    void (WINAPI *refresh)(void) = (void *)ord(uxtheme, 104);
    CHECK(services && refresh);
    if (!services || !refresh) return;
    CHECK(services() == (sizeof(void *) == 8 ? 3 : 0));   /* x64 QTS_AVAILABLE | QTS_RUNNING, Win11 WOW64 0 */
    refresh();
#ifndef __i386__
    CHECK(!signature);   /* Win11 26100 x64 has no #29 */
    return;
#endif
    if (!signature) { CHECK(0); return; }
    CHECK(signature(NULL) == E_INVALIDARG);
    HRESULT hr = signature(L"Q:\\wave1036\\no\\such.msstyles");
    CHECK(FAILED(hr) && HRESULT_FACILITY(hr) == FACILITY_WIN32 && hr != (HRESULT)0x8007000B);
    WCHAR self[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0);
    CHECK(signature(self) == (HRESULT)0x8007000B);   /* a PE without PACKTHEM_VERSION */
    CHECK(signature((const WCHAR *)noaccess) == E_INVALIDARG);
}

#ifdef __i386__
static void test_i386_arity(void)
{
    static WCHAR wbuf[8];
    static char abuf[8];
    static const struct { HMODULE *mod; int ord; const char *name; int n; } calls[] = {
        { &shlwapi, 186, NULL, 5 }, { &shlwapi, 190, NULL, 5 }, { &shlwapi, 195, NULL, 2 }, { &shlwapi, 258, NULL, 6 },
        { &shlwapi, 259, NULL, 1 }, { &shlwapi, 261, NULL, 0 }, { &shlwapi, 262, NULL, 1 }, { &shlwapi, 264, NULL, 4 },
        { &shlwapi, 265, NULL, 2 }, { &shlwapi, 279, NULL, 3 }, { &shlwapi, 363, NULL, 4 }, { &shlwapi, 291, NULL, 7 },
        { &shlwapi, 292, NULL, 7 },
        { &comctl32, 382, NULL, 1 }, { &comctl32, 414, NULL, 2 },
        { &shell32, 244, NULL, 2 }, { &shell32, 258, NULL, 0 }, { &shell32, 259, NULL, 0 }, { &shell32, 714, NULL, 1 },
        { &shell32, 0, "SheGetCurDrive", 0 }, { &shell32, 0, "SheRemoveQuotesW", 1 }, { &shell32, 0, "SheRemoveQuotesA", 1 },
        { &shell32, 0, "SheShortenPathW", 2 }, { &shell32, 0, "SheShortenPathA", 2 }, { &shell32, 0, "SheChangeDirExA", 1 },
        { &uxtheme, 1, NULL, 0 }, { &uxtheme, 29, NULL, 1 }, { &uxtheme, 104, NULL, 0 },
        { &oleaut32, 0, "SysAddRefString", 1 }, { &oleaut32, 0, "SysReleaseString", 1 },
    };
    BOOL (WINAPI *delete_q)(HANDLE) = (void *)ord(shlwapi, 262);
    for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++) {
        unsigned args[8] = { 0 }, eax = 0;
        if (calls[i].ord == 291 || calls[i].ord == 292) args[6] = 5;   /* a resource ID as value name: -1 at once */
        if (calls[i].name && !strcmp(calls[i].name, "SheRemoveQuotesW")) args[0] = (unsigned)(ULONG_PTR)wbuf;
        if (calls[i].name && !strcmp(calls[i].name, "SheRemoveQuotesA")) args[0] = (unsigned)(ULONG_PTR)abuf;
        if (calls[i].name && !strcmp(calls[i].name, "SheChangeDirExA")) args[0] = (unsigned)(ULONG_PTR)".";
        FARPROC fn = calls[i].name ? GetProcAddress(*calls[i].mod, calls[i].name) : ord(*calls[i].mod, calls[i].ord);
        CHECK(fn != NULL);
        if (!fn) continue;
        int drift = abi32_esp_drift((const void *)fn, args, calls[i].n, 0, &eax);
        if (drift) printf("%s %d drift %d bytes\n", calls[i].name ? calls[i].name : "ordinal", calls[i].ord, drift);
        CHECK(drift == 0);
        if (calls[i].mod == &shlwapi && calls[i].ord == 261 && eax && delete_q) CHECK(delete_q((HANDLE)(ULONG_PTR)eax));
    }
}
#endif

int main(void)
{
    shlwapi = LoadLibraryA("shlwapi.dll");
    comctl32 = LoadLibraryA("comctl32.dll");
    shell32 = LoadLibraryA("shell32.dll");
    uxtheme = LoadLibraryA("uxtheme.dll");
    oleaut32 = LoadLibraryA("oleaut32.dll");
    CHECK(shlwapi && comctl32 && shell32 && uxtheme && oleaut32);
    if (!shlwapi || !comctl32 || !shell32 || !uxtheme || !oleaut32) return 1;
    noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL);
    if (!noaccess) return 1;
    test_timers();
    test_com_helpers();
    test_msgbox_check_ex();
    test_comctl32();
    test_bstr_pin();
    test_shell32();
    test_uxtheme();
#ifdef __i386__
    test_i386_arity();
#endif
    if (fails) { printf("WAVE_1036 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1036 OK\n");
    return 0;
}
