/* Regression tests for Sweep-121 Wave 3 User32/Controls Win11 26100 parity:
 *   S121-OPEN-5  (S121-LU-06):  SetProp/GetProp/RemoveProp unified atom table
 *   S121-OPEN-6  (S121-LU-10):  SendMessage{W,A}(HWND_BROADCAST) returns 1
 *   S121-OPEN-7  (S121-LU-11):  PeekMessage{W,A} fmax == 0 unbounded upper bound
 *   S121-OPEN-8  (S121-LU-19):  UnionRect skips empty/inverted rects
 *   S121-OPEN-26 (S121-LU-12):  EDIT EM_SETSEL normalizes reversed ranges
 *   S121-OPEN-33 (S121-OSS-32): ClipCursor inverted rect returns TRUE & keeps LastError/clip
 *   S121-OPEN-34 (S121-OSS-37): ChangeWindowMessageFilterEx per-window ExtStatus & MSGFLT_RESET
 *   S121-OPEN-35 (S121-OSS-41): EnumThreadWindows returns TRUE on bogus/empty TID
 *   S121-OPEN-41 (S121-LU-04):  GetClassNameW n==1 untouched buf, n<0/NULL -> ERROR_NOACCESS
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define SEED 0x12345678u

/* ---- S121-OPEN-5: unified property atom table ---- */
static int g_enum_saw_int_atom;
static BOOL CALLBACK prop_enum_cb(HWND h, LPCWSTR name, HANDLE data)
{
    (void)h;
    if ((ULONG_PTR)name == 4661u && data == (HANDLE)(ULONG_PTR)0x112)
        g_enum_saw_int_atom++;
    return TRUE;
}

static void test_prop_unified_atoms(HINSTANCE hi)
{
    HWND h = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "create window");

    /* MAKEINTATOM -> "#<decimal>" lookup & removal */
    CHECK(SetPropW(h, (LPCWSTR)(ULONG_PTR)0x1234, (HANDLE)(ULONG_PTR)0x111), "SetPropW int atom");
    CHECK(GetPropW(h, L"#4660") == (HANDLE)(ULONG_PTR)0x111, "GetPropW #4660");
    CHECK(GetPropA(h, "#4660") == (HANDLE)(ULONG_PTR)0x111, "GetPropA #4660");
    CHECK(GetPropW(h, (LPCWSTR)(ULONG_PTR)0x1234) == (HANDLE)(ULONG_PTR)0x111, "GetPropW atom");
    CHECK(RemovePropW(h, L"#4660") == (HANDLE)(ULONG_PTR)0x111, "RemovePropW #4660");
    CHECK(GetPropW(h, (LPCWSTR)(ULONG_PTR)0x1234) == NULL, "removed int atom");

    /* "#<decimal>" -> MAKEINTATOM lookup & EnumProps integer atom parity */
    CHECK(SetPropW(h, L"#4661", (HANDLE)(ULONG_PTR)0x112), "SetPropW #4661");
    CHECK(GetPropW(h, (LPCWSTR)(ULONG_PTR)4661) == (HANDLE)(ULONG_PTR)0x112, "GetPropW 4661");
    g_enum_saw_int_atom = 0;
    EnumPropsW(h, prop_enum_cb);
    CHECK(g_enum_saw_int_atom == 1, "EnumPropsW saw integer atom 4661 (got %d)", g_enum_saw_int_atom);
    CHECK(RemovePropW(h, (LPCWSTR)(ULONG_PTR)4661) == (HANDLE)(ULONG_PTR)0x112, "RemovePropW 4661");

    /* String prop <-> GlobalFindAtomW */
    CHECK(SetPropW(h, L"S121_MyProp_1440", (HANDLE)(ULONG_PTR)0x222), "SetPropW string");
    ATOM a = GlobalFindAtomW(L"S121_MyProp_1440");
    CHECK(a >= 0xC000, "GlobalFindAtomW a=%#x", a);
    CHECK(GetPropW(h, L"s121_myprop_1440") == (HANDLE)(ULONG_PTR)0x222, "GetPropW ci");
    CHECK(GetPropW(h, (LPCWSTR)(ULONG_PTR)a) == (HANDLE)(ULONG_PTR)0x222, "GetPropW via atom");
    CHECK(RemovePropW(h, (LPCWSTR)(ULONG_PTR)a) == (HANDLE)(ULONG_PTR)0x222, "RemovePropW via atom");
    CHECK(GetPropW(h, L"S121_MyProp_1440") == NULL, "gone after atom remove");

    /* Reverse: MAKEINTATOM(global_atom) -> string GetPropW/SetPropW/RemovePropW */
    ATOM b = GlobalAddAtomW(L"S121_RevProp_1440");
    CHECK(b >= 0xC000, "GlobalAddAtomW b=%#x", b);
    CHECK(SetPropW(h, (LPCWSTR)(ULONG_PTR)b, (HANDLE)(ULONG_PTR)0x333), "SetPropW via global atom");
    CHECK(GetPropW(h, L"S121_RevProp_1440") == (HANDLE)(ULONG_PTR)0x333, "GetPropW string finds atom-set prop");
    CHECK(SetPropW(h, L"s121_revprop_1440", (HANDLE)(ULONG_PTR)0x444), "SetPropW overwrite via string");
    CHECK(GetPropW(h, (LPCWSTR)(ULONG_PTR)b) == (HANDLE)(ULONG_PTR)0x444, "GetPropW via atom sees overwrite");
    CHECK(RemovePropW(h, L"S121_RevProp_1440") == (HANDLE)(ULONG_PTR)0x444, "RemovePropW via string");
    CHECK(GetPropW(h, (LPCWSTR)(ULONG_PTR)b) == NULL, "gone after string remove");
    GlobalDeleteAtom(b);

    /* Indexed (>8 props) hash-map unification */
    for (int i = 0; i < 10; i++) {
        WCHAR nm[32];
        wsprintfW(nm, L"S121_Idx_%d", i);
        CHECK(SetPropW(h, nm, (HANDLE)(ULONG_PTR)(0x500 + i)), "SetPropW idx %d", i);
    }
    CHECK(SetPropW(h, (LPCWSTR)(ULONG_PTR)0x2345, (HANDLE)(ULONG_PTR)0x666), "SetPropW indexed int atom");
    CHECK(GetPropW(h, L"#9029") == (HANDLE)(ULONG_PTR)0x666, "indexed GetPropW #9029");
    ATOM a5 = GlobalFindAtomW(L"S121_Idx_5");
    CHECK(a5 >= 0xC000 && GetPropW(h, (LPCWSTR)(ULONG_PTR)a5) == (HANDLE)(ULONG_PTR)0x505, "indexed GetPropW via atom");
    CHECK(RemovePropW(h, (LPCWSTR)(ULONG_PTR)a5) == (HANDLE)(ULONG_PTR)0x505, "indexed RemovePropW via atom");
    CHECK(GetPropW(h, L"S121_Idx_5") == NULL, "indexed gone");
    CHECK(RemovePropW(h, L"#9029") == (HANDLE)(ULONG_PTR)0x666, "indexed RemovePropW #9029");

    /* Invalid names */
    CHECK(!SetPropW(h, NULL, (HANDLE)1), "SetPropW NULL");
    CHECK(!SetPropW(h, L"", (HANDLE)1), "SetPropW empty");
    CHECK(!SetPropW(h, L"#0", (HANDLE)1), "SetPropW #0");
    CHECK(!SetPropW(h, L"#49152", (HANDLE)1), "SetPropW #49152");

    DestroyWindow(h);
}

/* ---- S121-OPEN-6: SendMessage(HWND_BROADCAST) returns 1 ---- */
static UINT g_bcast_msg;
static int g_bcast_reg_hits, g_bcast_usr_hits;
static LRESULT CALLBACK bcast_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_bcast_msg) { g_bcast_reg_hits++; return 42; }
    if (m == WM_USER + 1) { g_bcast_usr_hits++; return 42; }
    return DefWindowProcW(h, m, w, l);
}

static void test_send_broadcast(HINSTANCE hi)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = bcast_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"S121_Bcast_1440";
    RegisterClassW(&wc);
    g_bcast_msg = RegisterWindowMessageW(L"S121_Bcast_Msg_1440");
    g_bcast_reg_hits = 0;
    g_bcast_usr_hits = 0;

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "create bcast window");

    LRESULT rw = SendMessageW(HWND_BROADCAST, g_bcast_msg, 7, 8);
    CHECK(rw == 1 && g_bcast_reg_hits == 1, "SendMessageW broadcast reg rw=%ld hits=%d", (long)rw, g_bcast_reg_hits);
    LRESULT ra = SendMessageA(HWND_BROADCAST, g_bcast_msg, 7, 8);
    CHECK(ra == 1 && g_bcast_reg_hits == 2, "SendMessageA broadcast reg ra=%ld hits=%d", (long)ra, g_bcast_reg_hits);

    LRESULT uw = SendMessageW(HWND_BROADCAST, WM_USER + 1, 7, 8);
    CHECK(uw == 1 && g_bcast_usr_hits == 0, "SendMessageW broadcast WM_USER+1 uw=%ld hits=%d", (long)uw, g_bcast_usr_hits);
    LRESULT ua = SendMessageA(HWND_BROADCAST, WM_USER + 1, 7, 8);
    CHECK(ua == 1 && g_bcast_usr_hits == 0, "SendMessageA broadcast WM_USER+1 ua=%ld hits=%d", (long)ua, g_bcast_usr_hits);

    DestroyWindow(h);
    UnregisterClassW(wc.lpszClassName, hi);
}

/* ---- S121-OPEN-7: PeekMessage fmax == 0 unbounded ---- */
static void test_peek_fmax_zero(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}

    CHECK(PostMessageW(NULL, WM_APP + 12, 11, 22), "PostMessageW(NULL)");
    CHECK(!PeekMessageW(&m, NULL, WM_APP + 20, WM_APP + 5, PM_NOREMOVE), "inverted range must fail");
    CHECK(!PeekMessageW(&m, NULL, WM_APP + 15, 0, PM_NOREMOVE), "fmin > msg with fmax==0 must fail");
    memset(&m, 0, sizeof m);
    CHECK(PeekMessageW(&m, NULL, WM_APP + 10, 0, PM_NOREMOVE) && m.message == WM_APP + 12,
          "fmax==0 unbounded must match WM_APP+12 (got %#x)", m.message);
    memset(&m, 0, sizeof m);
    CHECK(PeekMessageA(&m, NULL, WM_APP + 12, 0, PM_NOREMOVE) && m.message == WM_APP + 12,
          "PeekMessageA fmin==msg fmax==0");
    memset(&m, 0, sizeof m);
    CHECK(PeekMessageW(&m, NULL, 0, WM_APP + 12, PM_REMOVE) && m.message == WM_APP + 12 && m.wParam == 11 && m.lParam == 22,
          "fmin==0 fmax==WM_APP+12 remove");
    CHECK(!PeekMessageW(&m, NULL, WM_APP + 10, 0, PM_NOREMOVE), "drained");
}

/* ---- S121-OPEN-8: UnionRect empty / inverted / aliased ---- */
static void test_union_rect(void)
{
    RECT e0 = { 0, 0, 0, 0 }, b = { 10, 20, 30, 40 }, d = { 99, 99, 99, 99 };
    CHECK(UnionRect(&d, &e0, &b) && d.left == 10 && d.top == 20 && d.right == 30 && d.bottom == 40,
          "empty U b got %ld,%ld,%ld,%ld", d.left, d.top, d.right, d.bottom);
    CHECK(UnionRect(&d, &b, &e0) && d.left == 10 && d.top == 20 && d.right == 30 && d.bottom == 40,
          "b U empty got %ld,%ld,%ld,%ld", d.left, d.top, d.right, d.bottom);

    RECT e1 = { 5, 5, 5, 5 }, e2 = { 10, 10, 10, 10 }, d2 = { 1, 2, 3, 4 };
    CHECK(!UnionRect(&d2, &e1, &e2) && d2.left == 0 && d2.top == 0 && d2.right == 0 && d2.bottom == 0,
          "empty U empty got %ld,%ld,%ld,%ld", d2.left, d2.top, d2.right, d2.bottom);

    RECT inv = { 20, 20, 10, 10 }, inv2 = { 30, 30, 5, 5 }, d3 = { 7, 7, 7, 7 };
    CHECK(UnionRect(&d3, &inv, &b) && d3.left == 10 && d3.top == 20 && d3.right == 30 && d3.bottom == 40,
          "inv U b got %ld,%ld,%ld,%ld", d3.left, d3.top, d3.right, d3.bottom);
    CHECK(!UnionRect(&d3, &inv, &inv2) && d3.left == 0 && d3.top == 0 && d3.right == 0 && d3.bottom == 0,
          "inv U inv2");

    /* Aliasing */
    RECT al = { 10, 20, 30, 40 };
    CHECK(UnionRect(&al, &al, &e1) && al.left == 10 && al.top == 20 && al.right == 30 && al.bottom == 40, "alias d==a");
    CHECK(UnionRect(&al, &inv, &al) && al.left == 10 && al.top == 20 && al.right == 30 && al.bottom == 40, "alias d==b");
    RECT al_e = { 5, 5, 5, 5 };
    CHECK(!UnionRect(&al_e, &al_e, &al_e) && al_e.left == 0 && al_e.right == 0, "alias empty");
}

/* ---- S121-OPEN-26: EDIT EM_SETSEL reverse normalization ---- */
static void test_edit_em_setsel(HINSTANCE hi)
{
    HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 100, 50, NULL, NULL, hi, NULL);
    HWND ed = CreateWindowExW(0, L"Edit", L"0123456789", WS_CHILD, 0, 0, 80, 24, p, NULL, hi, NULL);
    CHECK(p && ed, "create edit");

    DWORD lo = 99, hi_sel = 99;
    CHECK(SendMessageW(ed, EM_SETSEL, 0, (LPARAM)-1) == 1, "EM_SETSEL all");
    SendMessageW(ed, EM_GETSEL, (WPARAM)&lo, (LPARAM)&hi_sel);
    CHECK(lo == 0 && hi_sel == 10, "all %lu..%lu", (unsigned long)lo, (unsigned long)hi_sel);

    CHECK(SendMessageW(ed, EM_SETSEL, 5, 2) == 1, "EM_SETSEL rev");
    SendMessageW(ed, EM_GETSEL, (WPARAM)&lo, (LPARAM)&hi_sel);
    CHECK(lo == 2 && hi_sel == 5, "rev %lu..%lu", (unsigned long)lo, (unsigned long)hi_sel);

    CHECK(SendMessageW(ed, EM_SETSEL, (WPARAM)-1, 0) == 1, "EM_SETSEL desel");
    SendMessageW(ed, EM_GETSEL, (WPARAM)&lo, (LPARAM)&hi_sel);
    CHECK(lo == 5 && hi_sel == 5, "desel after rev %lu..%lu (want 5..5)", (unsigned long)lo, (unsigned long)hi_sel);

    CHECK(SendMessageW(ed, EM_SETSEL, (WPARAM)-5, 999) == 1, "EM_SETSEL neg");
    SendMessageW(ed, EM_GETSEL, (WPARAM)&lo, (LPARAM)&hi_sel);
    CHECK(lo == 10 && hi_sel == 10, "neg %lu..%lu", (unsigned long)lo, (unsigned long)hi_sel);

    DestroyWindow(p);
}

/* ---- S121-OPEN-33: ClipCursor inverted rect ---- */
static void test_clipcursor_inverted(void)
{
    RECT init = { 0 }, box = { 10, 10, 60, 60 }, got = { 0 }, inv = { 100, 100, 50, 50 }, after = { 0 };
    CHECK(GetClipCursor(&init) && init.right > init.left && init.bottom > init.top, "init clip");
    CHECK(ClipCursor(&box), "ClipCursor box");
    CHECK(GetClipCursor(&got) && memcmp(&got, &box, sizeof box) == 0, "GetClipCursor box");

    SetLastError(SEED);
    BOOL ok_inv = ClipCursor(&inv);
    DWORD e_inv = GetLastError();
    CHECK(ok_inv && e_inv == SEED, "ClipCursor inv ok=%d err=%#lx", ok_inv, (unsigned long)e_inv);
    CHECK(GetClipCursor(&got) && memcmp(&got, &box, sizeof box) == 0, "clip preserved after inv");

    CHECK(ClipCursor(NULL), "ClipCursor NULL");
    CHECK(GetClipCursor(&after) && memcmp(&after, &init, sizeof init) == 0, "clip restored");
}

/* ---- S121-OPEN-34: ChangeWindowMessageFilterEx ExtStatus & MSGFLT_RESET ---- */
typedef struct { DWORD cbSize; DWORD ExtStatus; } CFS_;
typedef BOOL (WINAPI *p_cwmfe)(HWND, UINT, DWORD, CFS_ *);

static void test_change_wnd_msg_filter_ex(HINSTANCE hi)
{
    p_cwmfe fn = (p_cwmfe)GetProcAddress(GetModuleHandleW(L"user32.dll"), "ChangeWindowMessageFilterEx");
    CHECK(fn != NULL, "GetProcAddress ChangeWindowMessageFilterEx");
    if (!fn) return;

    HWND hw = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    HWND hw2 = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    CHECK(hw && hw2, "create filter windows");

    CFS_ cfs;
    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    CHECK(fn(hw, 0x233, 1 /* MSGFLT_ALLOW */, &cfs) && cfs.ExtStatus == 0, "allow1 ext=%lu", (unsigned long)cfs.ExtStatus);
    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    CHECK(fn(hw, 0x233, 1, &cfs) && cfs.ExtStatus == 1, "allow2 ext=%lu", (unsigned long)cfs.ExtStatus);

    /* Independent per-window state */
    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    CHECK(fn(hw2, 0x233, 1, &cfs) && cfs.ExtStatus == 0, "hw2 allow1 ext=%lu", (unsigned long)cfs.ExtStatus);

    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    CHECK(fn(hw, 0x233, 2 /* MSGFLT_DISALLOW */, &cfs) && cfs.ExtStatus == 0, "dis1 ext=%lu", (unsigned long)cfs.ExtStatus);
    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    CHECK(fn(hw, 0x233, 2, &cfs) && cfs.ExtStatus == 2, "dis2 ext=%lu", (unsigned long)cfs.ExtStatus);

    /* MSGFLT_RESET with m != 0 fails ERROR_INVALID_PARAMETER without touching ExtStatus */
    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    SetLastError(0);
    CHECK(!fn(hw, 0x233, 0 /* MSGFLT_RESET */, &cfs) && GetLastError() == ERROR_INVALID_PARAMETER && cfs.ExtStatus == 99,
          "reset m!=0 err=%lu ext=%lu", (unsigned long)GetLastError(), (unsigned long)cfs.ExtStatus);

    /* MSGFLT_RESET with m == 0 succeeds and clears per-window state */
    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    CHECK(fn(hw, 0, 0, &cfs) && cfs.ExtStatus == 0, "reset m==0 ext=%lu", (unsigned long)cfs.ExtStatus);
    cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99;
    CHECK(fn(hw, 0x233, 2, &cfs) && cfs.ExtStatus == 0, "dis after reset ext=%lu", (unsigned long)cfs.ExtStatus);

    /* Validation errors */
    cfs.cbSize = 4; cfs.ExtStatus = 99;
    SetLastError(0);
    CHECK(!fn(hw, 0x233, 1, &cfs) && GetLastError() == ERROR_INVALID_PARAMETER && cfs.ExtStatus == 99, "bad cbSize");
    cfs.cbSize = sizeof cfs;
    SetLastError(0);
    CHECK(!fn(hw, 0x233, 99, &cfs) && GetLastError() == ERROR_INVALID_PARAMETER, "bad action");
    SetLastError(0);
    CHECK(!fn((HWND)(ULONG_PTR)0x12345u, 0x233, 1, &cfs) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "bad hwnd");

    DestroyWindow(hw2);
    DestroyWindow(hw);
}

/* ---- S121-OPEN-35: EnumThreadWindows bogus/empty TID ---- */
static DWORD WINAPI empty_worker(LPVOID arg)
{
    WaitForSingleObject((HANDLE)arg, 5000);
    return 0;
}

static BOOL CALLBACK count_wnd_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
    return TRUE;
}

static BOOL CALLBACK stop_first_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
    return FALSE;
}

static void test_enum_thread_windows(HINSTANCE hi)
{
    int cnt = 0;
    CHECK(EnumThreadWindows(0x7FFFFFF0u, count_wnd_cb, (LPARAM)&cnt) && cnt == 0,
          "EnumThreadWindows bogus TID cnt=%d", cnt);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD tid = 0;
    HANDLE th = CreateThread(NULL, 0, empty_worker, ev, 0, &tid);
    CHECK(th != NULL, "create empty worker");
    cnt = 0;
    CHECK(EnumThreadWindows(tid, count_wnd_cb, (LPARAM)&cnt) && cnt == 0,
          "EnumThreadWindows non-GUI thread cnt=%d", cnt);
    SetEvent(ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ev);

    HWND h1 = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    HWND h2 = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    cnt = 0;
    CHECK(!EnumThreadWindows(GetCurrentThreadId(), stop_first_cb, (LPARAM)&cnt) && cnt == 1,
          "EnumThreadWindows early stop cnt=%d", cnt);
    SetLastError(0);
    CHECK(!EnumThreadWindows(GetCurrentThreadId(), NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumThreadWindows NULL cb");
    DestroyWindow(h2);
    DestroyWindow(h1);
}

/* ---- S121-OPEN-41: GetClassNameW n==1 / n<0 / NULL ---- */
static void test_get_class_name(HINSTANCE hi)
{
    HWND h = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    HWND desk = GetDesktopWindow();
    CHECK(h && desk, "windows");

    WCHAR wb[8];
    char ab[8];

    wb[0] = L'Z'; SetLastError(SEED);
    CHECK(GetClassNameW(h, wb, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wb[0] == L'Z', "W n=0");

    wb[0] = L'Z'; wb[1] = L'Q'; SetLastError(SEED);
    CHECK(GetClassNameW(h, wb, 1) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wb[0] == L'Z' && wb[1] == L'Q',
          "W n=1 hw err=%lu wb0=%#x", (unsigned long)GetLastError(), wb[0]);

    wb[0] = L'Y'; wb[1] = L'Q'; SetLastError(SEED);
    CHECK(GetClassNameW(desk, wb, 1) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wb[0] == L'Y' && wb[1] == L'Q',
          "W n=1 desk err=%lu wb0=%#x", (unsigned long)GetLastError(), wb[0]);

    wb[0] = L'Z'; wb[1] = L'Z'; wb[2] = L'Z'; SetLastError(SEED);
    CHECK(GetClassNameW(h, wb, 2) == 1 && GetLastError() == SEED && wb[0] == L'S' && wb[1] == 0, "W n=2");

    wb[0] = L'K'; SetLastError(SEED);
    CHECK(GetClassNameW(h, wb, -1) == 0 && GetLastError() == ERROR_NOACCESS && wb[0] == L'K',
          "W n=-1 err=%lu", (unsigned long)GetLastError());

    SetLastError(SEED);
    CHECK(GetClassNameW(h, NULL, 10) == 0 && GetLastError() == ERROR_NOACCESS,
          "W NULL n=10 err=%lu", (unsigned long)GetLastError());
    SetLastError(SEED);
    CHECK(GetClassNameW(h, NULL, 1) == 0 && GetLastError() == ERROR_NOACCESS,
          "W NULL n=1 err=%lu", (unsigned long)GetLastError());
    SetLastError(SEED);
    CHECK(GetClassNameW(desk, NULL, 1) == 0 && GetLastError() == ERROR_NOACCESS,
          "W desk NULL n=1 err=%lu", (unsigned long)GetLastError());

    ab[0] = 'Z'; SetLastError(SEED);
    CHECK(GetClassNameA(h, ab, 0) == 0 && GetLastError() == SEED && ab[0] == 'Z', "A n=0");
    ab[0] = 'Z'; SetLastError(SEED);
    CHECK(GetClassNameA(h, ab, 1) == 0 && GetLastError() == SEED && ab[0] == 0, "A n=1");
    ab[0] = 'Z'; ab[1] = 'Z'; SetLastError(SEED);
    CHECK(GetClassNameA(h, ab, 2) == 1 && GetLastError() == SEED && ab[0] == 'S' && ab[1] == 0, "A n=2");
    SetLastError(SEED);
    CHECK(GetClassNameA(h, ab, -1) == 0 && GetLastError() == SEED, "A n=-1");

    DestroyWindow(h);
}

int main(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    test_prop_unified_atoms(hi);
    test_send_broadcast(hi);
    test_peek_fmax_zero();
    test_union_rect();
    test_edit_em_setsel(hi);
    test_clipcursor_inverted();
    test_change_wnd_msg_filter_ex(hi);
    test_enum_thread_windows(hi);
    test_get_class_name(hi);

    if (g_fails) {
        printf("TEST_S121_U32_MISC_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_S121_U32_MISC_1440 OK\n");
    return 0;
}
