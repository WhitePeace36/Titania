/* Wave 1031, stub burn-down wave 2: shell32's Windows 11 ordinal-only exports that answered E_NOTIMPL.
 *  1. #86/#87 SHRegisterDragDrop/SHRevokeDragDrop are RegisterDragDrop/RevokeDragDrop (codes for a bad window, a NULL
 *     target, a double registration, a revoke of nothing).
 *  2. #121 SHFlushClipboard answers as OleFlushClipboard, #123 SHFreeUnusedLibraries runs, #151 SHLoadOLE is S_OK.
 *  3. #640/#641 NTSHChangeNotifyRegister/Deregister: a registration that gets SHChangeNotification_Lock handles
 *     (SHCNRF_NewDelivery), bad windows / entry arrays refused (an unreadable array gives 0, not a fault).
 *  4. #660 FileIconInit builds the system image lists; #194 SHCreatePropSheetExtArrayEx with and without a data object.
 *  5. #84 SHIsBadInterfacePtr on a good object, NULL, a NULL / freed vtable and a NULL Release.
 *  6. #200-#202 SHLocalAlloc/Free/ReAlloc are the Local heap; #203 AddCommasW groups with the locale's separator;
 *     #204 ShortSizeFormatW is StrFormatByteSizeW's text; an unwritable buffer gives NULL.
 *  7. i386: every ordinal above and the failing ones (#54, #91, #185, #209, #210, #525) pop exactly their stdcall
 *     arguments (the 0-argument E_NOTIMPL stubs left ESP off); the failing ones return 0, not E_NOTIMPL (TRUE).
 * Prints WAVE_1031 OK. */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static HMODULE shell32;
static FARPROC ord(int n) { return GetProcAddress(shell32, MAKEINTRESOURCEA(n)); }

/* ------------------------------------------------------------ a minimal IDropTarget (also the "good object") */
static LONG dt_refs = 1;
static HRESULT STDMETHODCALLTYPE dt_qi(IDropTarget *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDropTarget)) { *out = t; InterlockedIncrement(&dt_refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dt_addref(IDropTarget *t) { (void)t; return InterlockedIncrement(&dt_refs); }
static ULONG STDMETHODCALLTYPE dt_release(IDropTarget *t) { (void)t; return InterlockedDecrement(&dt_refs); }
static HRESULT STDMETHODCALLTYPE dt_enter(IDropTarget *t, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)t; (void)d; (void)k; (void)p; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_over(IDropTarget *t, DWORD k, POINTL p, DWORD *e) { (void)t; (void)k; (void)p; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_leave(IDropTarget *t) { (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_drop(IDropTarget *t, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)t; (void)d; (void)k; (void)p; (void)e; return S_OK; }
static IDropTargetVtbl dt_vtbl = { dt_qi, dt_addref, dt_release, dt_enter, dt_over, dt_leave, dt_drop };
static IDropTarget drop_target = { &dt_vtbl };

/* a data object for SHCreatePropSheetExtArrayEx's handlers: it has no data */
static HRESULT STDMETHODCALLTYPE do_qi(IDataObject *d, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) { *out = d; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE do_ref(IDataObject *d) { (void)d; return 1; }
static HRESULT STDMETHODCALLTYPE do_get(IDataObject *d, FORMATETC *f, STGMEDIUM *m) { (void)d; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE do_query(IDataObject *d, FORMATETC *f) { (void)d; (void)f; return DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE do_canon(IDataObject *d, FORMATETC *f, FORMATETC *o) { (void)d; (void)f; (void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_set(IDataObject *d, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)d; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_enum(IDataObject *d, DWORD dir, IEnumFORMATETC **e) { (void)d; (void)dir; *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_advise(IDataObject *d, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)d; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE do_unadvise(IDataObject *d, DWORD c) { (void)d; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE do_enumadv(IDataObject *d, IEnumSTATDATA **e) { (void)d; *e = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl do_vtbl = { do_qi, do_ref, do_ref, do_get, do_get, do_query, do_canon, do_set, do_enum, do_advise, do_unadvise, do_enumadv };
static IDataObject data_object = { &do_vtbl };

/* ------------------------------------------------------------ a window that records the change notification */
#define WM_SHNOTIFY (WM_APP + 31)
static HANDLE (WINAPI *p_shcn_lock)(HANDLE, DWORD, LPITEMIDLIST **, LONG *);
static BOOL (WINAPI *p_shcn_unlock)(HANDLE);
static LONG got_ev;
static int got_locked, got_unlocked;
static int got_msgs;
static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SHNOTIFY) {
        got_msgs++;
        if (p_shcn_lock && p_shcn_unlock) {
            LPITEMIDLIST *pidls = NULL;
            LONG ev = 0;
            HANDLE l = p_shcn_lock((HANDLE)wp, (DWORD)lp, &pidls, &ev);
            if (l) {
                got_locked++;
                got_ev = ev;
                if (p_shcn_unlock(l)) got_unlocked++;
            }
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static HWND make_window(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"wave1031";
    RegisterClassW(&wc);
    return CreateWindowW(L"wave1031", L"wave1031", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
}

static void test_dragdrop(HWND hwnd)
{
    HRESULT (WINAPI *reg)(HWND, IDropTarget *) = (void *)ord(86);
    HRESULT (WINAPI *revoke)(HWND) = (void *)ord(87);
    CHECK(reg && revoke);
    if (!reg || !revoke) return;
    CHECK(reg(hwnd, NULL) == E_INVALIDARG);
    CHECK(reg((HWND)(ULONG_PTR)0xdead0, &drop_target) == DRAGDROP_E_INVALIDHWND);
    CHECK(reg(hwnd, &drop_target) == S_OK);
    CHECK(reg(hwnd, &drop_target) == DRAGDROP_E_ALREADYREGISTERED);
    CHECK(RevokeDragDrop(hwnd) == S_OK);            /* the ole32 registration it made */
    CHECK(reg(hwnd, &drop_target) == S_OK);
    CHECK(revoke(hwnd) == S_OK);
    CHECK(revoke(hwnd) == DRAGDROP_E_NOTREGISTERED);
    CHECK(revoke((HWND)(ULONG_PTR)0xdead0) == DRAGDROP_E_INVALIDHWND);
    CHECK(dt_refs == 1);
}

static void test_ole_helpers(void)
{
    HRESULT (WINAPI *flush)(void) = (void *)ord(121);
    void (WINAPI *free_unused)(void) = (void *)ord(123);
    HRESULT (WINAPI *load_ole)(LPARAM) = (void *)ord(151);
    CHECK(flush && free_unused && load_ole);
    if (!flush || !free_unused || !load_ole) return;
    HRESULT direct = OleFlushClipboard();
    CHECK(flush() == direct);
    free_unused();
    CHECK(load_ole(0) == S_OK);
    CHECK(load_ole(1) == S_OK);
}

static void test_change_notify(HWND hwnd)
{
    ULONG (WINAPI *nt_reg)(HWND, int, LONG, UINT, int, const SHChangeNotifyEntry *) = (void *)ord(640);
    BOOL (WINAPI *nt_dereg)(ULONG) = (void *)ord(641);
    p_shcn_lock = (HANDLE (WINAPI *)(HANDLE, DWORD, LPITEMIDLIST **, LONG *))
        GetProcAddress(shell32, "SHChangeNotification_Lock");
    p_shcn_unlock = (BOOL (WINAPI *)(HANDLE))GetProcAddress(shell32, "SHChangeNotification_Unlock");
    CHECK(nt_reg && nt_dereg && p_shcn_lock && p_shcn_unlock);
    if (!nt_reg || !nt_dereg || !p_shcn_lock || !p_shcn_unlock) return;

    SHChangeNotifyEntry e = { NULL, TRUE };
    CHECK(nt_reg((HWND)(ULONG_PTR)0xdead0, SHCNRF_ShellLevel, SHCNE_ASSOCCHANGED, WM_SHNOTIFY, 1, &e) == 0);
    CHECK(nt_reg(hwnd, SHCNRF_ShellLevel, SHCNE_ASSOCCHANGED, WM_SHNOTIFY, 1, NULL) == 0);
    CHECK(nt_reg(hwnd, SHCNRF_ShellLevel, SHCNE_ASSOCCHANGED, WM_SHNOTIFY, 1, (const SHChangeNotifyEntry *)(ULONG_PTR)16) == 0);
    ULONG id = nt_reg(hwnd, SHCNRF_ShellLevel, SHCNE_ASSOCCHANGED, WM_SHNOTIFY, 1, &e);
    CHECK(id != 0);
    got_msgs = 0; got_locked = 0; got_unlocked = 0; got_ev = 0;
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSH, NULL, NULL);
    MSG msg;
    for (int i = 0; i < 50 && !got_msgs; i++) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (!got_msgs) Sleep(10);
    }
    CHECK(got_msgs == 1);
    CHECK(got_locked == 1);                       /* new delivery: wParam is a shared-memory handle */
    CHECK(got_ev == SHCNE_ASSOCCHANGED);
    CHECK(got_unlocked == 1);
    CHECK(nt_dereg(id));
    CHECK(!nt_dereg(id));
    CHECK(!nt_dereg(0));
}

static void test_icons_and_sheets(void)
{
    BOOL (WINAPI *file_icon_init)(BOOL) = (void *)ord(660);
    HPSXA (WINAPI *ex)(HKEY, LPCWSTR, UINT, IDataObject *) = (void *)ord(194);
    BOOL (WINAPI *get_lists)(HIMAGELIST *, HIMAGELIST *) = (void *)GetProcAddress(shell32, "Shell_GetImageLists");
    HPSXA (WINAPI *create)(HKEY, LPCWSTR, UINT) = (void *)GetProcAddress(shell32, "SHCreatePropSheetExtArray");
    void (WINAPI *destroy)(HPSXA) = (void *)GetProcAddress(shell32, "SHDestroyPropSheetExtArray");
    CHECK(file_icon_init && ex && get_lists && create && destroy);
    if (!file_icon_init || !ex || !get_lists || !create || !destroy) return;

    CHECK(file_icon_init(TRUE));
    CHECK(file_icon_init(FALSE));
    HIMAGELIST large = NULL, small = NULL;
    CHECK(get_lists(&large, &small) && large && small);

    CHECK(ex(NULL, L"*", 8, NULL) == NULL);
    CHECK(ex(HKEY_CLASSES_ROOT, NULL, 8, NULL) == NULL);
    CHECK(ex(HKEY_CLASSES_ROOT, L"*", 8, (IDataObject *)(ULONG_PTR)16) == NULL);
    HPSXA plain = create(HKEY_CLASSES_ROOT, L"*", 8);
    HPSXA a = ex(HKEY_CLASSES_ROOT, L"*", 8, NULL);
    HPSXA b = ex(HKEY_CLASSES_ROOT, L"*", 8, &data_object);
    CHECK((plain != NULL) == (a != NULL));
    CHECK((plain != NULL) == (b != NULL));
    if (plain) destroy(plain);
    if (a) destroy(a);
    if (b) destroy(b);
}

static void test_bad_interface_ptr(void)
{
    BOOL (WINAPI *bad)(const void *, UINT) = (void *)ord(84);
    CHECK(bad != NULL);
    if (!bad) return;
    CHECK(!bad(&drop_target, sizeof dt_vtbl));
    CHECK(!bad(&drop_target, 0));
    CHECK(bad(NULL, sizeof dt_vtbl));
    struct { void *vtbl; } null_vtbl = { NULL };
    CHECK(bad(&null_vtbl, sizeof dt_vtbl));
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL);
    if (page) {
        void **vt = page;
        vt[0] = (void *)dt_qi; vt[1] = (void *)dt_addref; vt[2] = NULL;
        struct { void *vtbl; } null_release = { page };
        CHECK(bad(&null_release, 3 * sizeof(void *)));
        vt[2] = (void *)dt_release;
        CHECK(!bad(&null_release, 3 * sizeof(void *)));
        VirtualFree(page, 0, MEM_RELEASE);
        CHECK(bad(&null_release, 3 * sizeof(void *)));   /* the vtable's page is gone */
    }
}

static void test_local_heap_and_text(void)
{
    HLOCAL (WINAPI *la)(UINT, SIZE_T) = (void *)ord(200);
    HLOCAL (WINAPI *lf)(HLOCAL) = (void *)ord(201);
    HLOCAL (WINAPI *lr)(HLOCAL, SIZE_T, UINT) = (void *)ord(202);
    LPWSTR (WINAPI *commas)(DWORD, LPWSTR) = (void *)ord(203);
    LPWSTR (WINAPI *short_size)(DWORD, LPWSTR) = (void *)ord(204);
    CHECK(la && lf && lr && commas && short_size);
    if (!la || !lf || !lr || !commas || !short_size) return;

    BYTE *p = la(LMEM_ZEROINIT, 16);
    CHECK(p != NULL && LocalSize(p) == 16);
    if (p) {
        BYTE zero[16] = { 0 };
        CHECK(!memcmp(p, zero, 16));
        BYTE *q = lr(p, 64, LMEM_MOVEABLE | LMEM_ZEROINIT);
        CHECK(q != NULL && LocalSize(q) >= 64);
        if (q) p = q;
        CHECK(lf(p) == NULL);
    }
    SetLastError(0xdeadbeef);
    CHECK(la(LMEM_FIXED, ~(SIZE_T)0 / 2) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(lf(NULL) == NULL);

    WCHAR sep[8] = L",", expect[64], buf[64];
    if (!GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, sep, 8)) wcscpy(sep, L",");
    CHECK(commas(0, buf) == buf && !wcscmp(buf, L"0"));
    CHECK(commas(999, buf) == buf && !wcscmp(buf, L"999"));
    swprintf(expect, 64, L"1%ls234%ls567", sep, sep);
    CHECK(commas(1234567, buf) == buf && !wcscmp(buf, expect));
    swprintf(expect, 64, L"4%ls294%ls967%ls295", sep, sep, sep);
    CHECK(commas(0xFFFFFFFFu, buf) == buf && !wcscmp(buf, expect));
    CHECK(commas(5, (LPWSTR)(ULONG_PTR)16) == NULL);

    static const DWORD sizes[] = { 0, 532, 1340, 23506, 1048576, 0xFFFFFFFFu };
    for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        StrFormatByteSizeW(sizes[i], expect, 64);
        CHECK(short_size(sizes[i], buf) == buf && !wcscmp(buf, expect));
    }
    CHECK(short_size(5, (LPWSTR)(ULONG_PTR)16) == NULL);
}

/* the ordinals that do not exist here fail with 0 (E_NOTIMPL read as TRUE / a count before); the number and drive ones work */
static void test_failing_ordinals(void)
{
    int (WINAPI *logoff)(HWND) = (void *)ord(54);
    BOOL (WINAPI *find_computer)(LPCITEMIDLIST, LPCITEMIDLIST) = (void *)ord(91);
    void (WINAPI *disk_full)(HWND, int) = (void *)ord(185);
    int (WINAPI *i64)(LONGLONG, LPWSTR, UINT, BOOL, void *, DWORD) = (void *)ord(209);
    int (WINAPI *li)(const LARGE_INTEGER *, LPWSTR, UINT, BOOL, void *, DWORD) = (void *)ord(210);
    int (WINAPI *drive_flags)(int, BOOL) = (void *)ord(525);
    CHECK(logoff && find_computer && disk_full && i64 && li && drive_flags);
    if (!logoff || !find_computer || !disk_full || !i64 || !li || !drive_flags) return;
    WCHAR buf[64];
    LARGE_INTEGER v;
    v.QuadPart = 5;
    CHECK(logoff(NULL) == 0);
    CHECK(!find_computer(NULL, NULL));
    disk_full(NULL, 2);
    /* Int64ToString / LargeIntegerToString / RealDriveTypeFlags became real in wave 1059 (tests/wave_1059_stub_burn_w6.c) */
    CHECK(i64(5, buf, 64, FALSE, NULL, 0) == 1 && !wcscmp(buf, L"5"));
    CHECK(li(&v, buf, 64, FALSE, NULL, 0) == 1 && !wcscmp(buf, L"5"));
    CHECK(drive_flags(2, FALSE) == (int)GetDriveTypeW(L"C:\\"));
}

#ifdef __i386__
/* bytes the callee left on the stack: 0 when a stdcall function pops exactly its n arguments */
static unsigned stack_left(FARPROC fn, const DWORD *args, unsigned n)
{
    unsigned left;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "movl %[n], %%ecx\n"
        "1:\n\t"
        "pushl -4(%[a],%%ecx,4)\n\t"
        "loop 1b\n\t"
        "call *%[fn]\n\t"
        "movl %%esi, %%eax\n\t"
        "subl %%esp, %%eax\n\t"
        "movl %%esi, %%esp\n\t"
        : "=a"(left)
        : [a] "r"(args), [n] "r"(n), [fn] "r"(fn)
        : "ecx", "edx", "esi", "memory", "cc");
    return left;
}

static void test_i386_arity(void)
{
    static WCHAR buf[64];
    static const struct { int ord; unsigned n; } calls[] = {
        { 54, 1 }, { 84, 2 }, { 86, 2 }, { 87, 1 }, { 91, 2 }, { 121, 0 }, { 123, 0 }, { 151, 1 }, { 185, 2 },
        { 194, 4 }, { 200, 2 }, { 201, 1 }, { 202, 3 }, { 203, 2 }, { 204, 2 }, { 209, 7 }, { 210, 6 },
        { 525, 2 }, { 640, 6 }, { 641, 1 }, { 660, 1 },
    };
    for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++) {
        DWORD args[8] = { 0 };
        if (calls[i].ord == 203 || calls[i].ord == 204) { args[0] = 7; args[1] = (DWORD)(ULONG_PTR)buf; }
        FARPROC fn = ord(calls[i].ord);
        CHECK(fn != NULL);
        if (!fn) continue;
        if (!calls[i].n) { fn(); continue; }   /* nothing to pop; called through the plain pointer */
        unsigned left = stack_left(fn, args, calls[i].n);
        if (left) printf("ordinal %d left %u bytes\n", calls[i].ord, left);
        CHECK(left == 0);
    }
}
#endif

int main(void)
{
    shell32 = LoadLibraryA("shell32.dll");
    CHECK(shell32 != NULL);
    if (!shell32) return 1;
    CHECK(OleInitialize(NULL) == S_OK);
    HWND hwnd = make_window();
    CHECK(hwnd != NULL);
    if (hwnd) {
        test_dragdrop(hwnd);
        test_change_notify(hwnd);
    }
    test_ole_helpers();
    test_icons_and_sheets();
    test_bad_interface_ptr();
    test_local_heap_and_text();
    test_failing_ordinals();
#ifdef __i386__
    test_i386_arity();
#endif
    if (hwnd) DestroyWindow(hwnd);
    OleUninitialize();
    if (fails) { printf("WAVE_1031 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1031 OK\n");
    return 0;
}
