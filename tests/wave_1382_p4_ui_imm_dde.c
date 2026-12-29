/*
 * Wave 1382 (Pass-4 UI Controls, IMM, DDE, Clipboard, Win32u, GDI & WLDAP32 Siblings)
 * Dual-arch regression test pinning all 13 fixes.
 */
#define COBJMACROS
#include <windows.h>
#include <commdlg.h>
#include <dde.h>
#include <sddl.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. ComboBox edit_sub UAF */
static HWND g_cb_destroy_target;
static int g_cb_destroy_code;
static int g_cb_destroyed_count;

static LRESULT CALLBACK cb_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND && g_cb_destroy_target && (HWND)lp == g_cb_destroy_target &&
        HIWORD(wp) == (WORD)g_cb_destroy_code) {
        HWND tgt = g_cb_destroy_target;
        g_cb_destroy_target = NULL;
        DestroyWindow(tgt);
        g_cb_destroyed_count++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_combobox_edit_sub_destroy(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = cb_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1382ComboParent";
    RegisterClassW(&wc);

    HWND parent = CreateWindowW(L"W1382ComboParent", L"", WS_OVERLAPPEDWINDOW,
                                0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "combo parent created");

    /* (a) Destroy combobox during CBN_SETFOCUS fired from edit_sub WM_SETFOCUS */
    HWND cb1 = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                             10, 10, 150, 120, parent, (HMENU)101, wc.hInstance, NULL);
    CHECK(cb1 != NULL, "cb1 created");
    COMBOBOXINFO cbi = { sizeof(cbi) };
    CHECK(GetComboBoxInfo(cb1, &cbi) && cbi.hwndItem != NULL, "cb1 has edit child");
    g_cb_destroy_target = cb1;
    g_cb_destroy_code = CBN_SETFOCUS;
    g_cb_destroyed_count = 0;
    SendMessageW(cbi.hwndItem, WM_SETFOCUS, 0, 0);
    CHECK(g_cb_destroyed_count == 1 && !IsWindow(cb1), "cb1 destroyed safely in edit_sub WM_SETFOCUS");

    /* (b) Destroy combobox during CBN_DROPDOWN fired from edit_sub WM_KEYDOWN VK_F4 */
    HWND cb2 = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                             10, 10, 150, 120, parent, (HMENU)102, wc.hInstance, NULL);
    CHECK(cb2 != NULL, "cb2 created");
    SendMessageW(cb2, CB_ADDSTRING, 0, (LPARAM)L"one");
    SendMessageW(cb2, CB_ADDSTRING, 0, (LPARAM)L"two");
    cbi.cbSize = sizeof(cbi);
    CHECK(GetComboBoxInfo(cb2, &cbi) && cbi.hwndItem != NULL, "cb2 has edit child");
    g_cb_destroy_target = cb2;
    g_cb_destroy_code = CBN_DROPDOWN;
    g_cb_destroyed_count = 0;
    SendMessageW(cbi.hwndItem, WM_KEYDOWN, VK_F4, 0);
    CHECK(g_cb_destroyed_count == 1 && !IsWindow(cb2), "cb2 destroyed safely in edit_sub WM_KEYDOWN VK_F4");

    /* (c) Destroy combobox during CBN_SELCHANGE fired from edit_sub WM_KEYDOWN VK_DOWN */
    HWND cb3 = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                             10, 10, 150, 120, parent, (HMENU)103, wc.hInstance, NULL);
    CHECK(cb3 != NULL, "cb3 created");
    SendMessageW(cb3, CB_ADDSTRING, 0, (LPARAM)L"alpha");
    SendMessageW(cb3, CB_ADDSTRING, 0, (LPARAM)L"beta");
    cbi.cbSize = sizeof(cbi);
    CHECK(GetComboBoxInfo(cb3, &cbi) && cbi.hwndItem != NULL, "cb3 has edit child");
    g_cb_destroy_target = cb3;
    g_cb_destroy_code = CBN_SELCHANGE;
    g_cb_destroyed_count = 0;
    SendMessageW(cbi.hwndItem, WM_KEYDOWN, VK_DOWN, 0);
    CHECK(g_cb_destroyed_count == 1 && !IsWindow(cb3), "cb3 destroyed safely in edit_sub WM_KEYDOWN VK_DOWN");

    DestroyWindow(parent);
}

/* ------------------------------------------------------------------ 2. FindReplace fr_state UAF */
static UINT g_fr_msg;
static HWND g_fr_dlg;
static int g_fr_owner_destroyed;
static WNDPROC g_fr_edit_old;

static LRESULT CALLBACK fr_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (g_fr_msg && m == g_fr_msg && g_fr_dlg) {
        HWND d = g_fr_dlg;
        g_fr_dlg = NULL;
        DestroyWindow(d);
        g_fr_owner_destroyed++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK fr_edit_destroy_sub(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXTLENGTH && g_fr_dlg) {
        HWND d = g_fr_dlg;
        g_fr_dlg = NULL;
        DestroyWindow(d);
        return 0;
    }
    return CallWindowProcW(g_fr_edit_old, h, m, wp, lp);
}

static UINT_PTR CALLBACK fr_destroy_hook(HWND d, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (m == WM_APP + 77) {
        DestroyWindow(d);
        return 0; /* fall through into fr_dlg_proc after WM_NCDESTROY */
    }
    return 0;
}

static void test_findreplace_destroy_reentrant(void)
{
    g_fr_msg = RegisterWindowMessageW(FINDMSGSTRINGW);
    WNDCLASSW wc = {};
    wc.lpfnWndProc = fr_owner_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1382FROwner";
    RegisterClassW(&wc);

    HWND owner = CreateWindowW(L"W1382FROwner", L"", WS_OVERLAPPEDWINDOW,
                               0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL, "fr owner created");

    /* (a) Destroy dialog during fr_sync_to_caller via subclassed edt1 WM_GETTEXTLENGTH */
    WCHAR buf1[64] = L"needle";
    FINDREPLACEW fr1 = {};
    fr1.lStructSize = sizeof(fr1);
    fr1.hwndOwner = owner;
    fr1.lpstrFindWhat = buf1;
    fr1.wFindWhatLen = 64;
    HWND d1 = FindTextW(&fr1);
    CHECK(d1 != NULL, "FindTextW #1 created");
    if (d1) {
        HWND ed = GetDlgItem(d1, 0x0480 /* edt1 */);
        CHECK(ed != NULL, "edt1 found");
        g_fr_dlg = d1;
        g_fr_edit_old = (WNDPROC)SetWindowLongPtrW(ed, GWLP_WNDPROC, (LONG_PTR)fr_edit_destroy_sub);
        SendMessageW(d1, WM_COMMAND, IDOK, 0);
        CHECK(!IsWindow(d1), "d1 destroyed safely during fr_sync_to_caller");
    }

    /* (b) Owner destroys dialog synchronously inside FINDMSGSTRING on WM_CLOSE */
    WCHAR buf2[64] = L"abc";
    FINDREPLACEW fr2 = {};
    fr2.lStructSize = sizeof(fr2);
    fr2.hwndOwner = owner;
    fr2.Flags = FR_ENABLEHOOK;
    fr2.lpfnHook = fr_destroy_hook;
    fr2.lpstrFindWhat = buf2;
    fr2.wFindWhatLen = 64;
    HWND d2 = FindTextW(&fr2);
    CHECK(d2 != NULL, "FindTextW #2 created");
    if (d2) {
        g_fr_dlg = d2;
        g_fr_owner_destroyed = 0;
        SendMessageW(d2, WM_CLOSE, 0, 0);
        CHECK(g_fr_owner_destroyed == 1 && !IsWindow(d2), "d2 destroyed safely in owner FINDMSGSTRING");
    }

    /* (c) Hook destroys dialog and returns 0 */
    WCHAR buf3[64] = L"xyz";
    FINDREPLACEW fr3 = {};
    fr3.lStructSize = sizeof(fr3);
    fr3.hwndOwner = owner;
    fr3.Flags = FR_ENABLEHOOK;
    fr3.lpfnHook = fr_destroy_hook;
    fr3.lpstrFindWhat = buf3;
    fr3.wFindWhatLen = 64;
    HWND d3 = FindTextW(&fr3);
    CHECK(d3 != NULL, "FindTextW #3 created");
    if (d3) {
        SendMessageW(d3, WM_APP + 77, 0, 0);
        CHECK(!IsWindow(d3), "d3 destroyed safely inside FR_ENABLEHOOK");
    }

    DestroyWindow(owner);
}

/* ------------------------------------------------------------------ 3. DDE lParam GlobalSize + probe */
static void test_dde_lparam_bounds_and_probe(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc for RO page");
    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    /* Unprobed lo/hi pointers on both packed and unpacked DDE messages */
    UINT_PTR lo = 0x1111, hi = 0x2222;
    LPARAM packed = PackDDElParam(WM_DDE_ACK, 0xAA, 0xBB);
    CHECK(packed != 0, "PackDDElParam succeeded");
    CHECK(!UnpackDDElParam(WM_DDE_ACK, packed, (UINT_PTR *)ro, &hi), "UnpackDDElParam rejects RO lo");
    CHECK(!UnpackDDElParam(WM_DDE_ACK, packed, &lo, (UINT_PTR *)ro), "UnpackDDElParam rejects RO hi");
    CHECK(!UnpackDDElParam(WM_DDE_EXECUTE, 0x1234, (UINT_PTR *)ro, &hi), "UnpackDDElParam(EXECUTE) rejects RO lo");
    CHECK(UnpackDDElParam(WM_DDE_ACK, packed, &lo, &hi) && lo == 0xAA && hi == 0xBB, "valid UnpackDDElParam");
    CHECK(FreeDDElParam(WM_DDE_ACK, packed), "FreeDDElParam");

    /* Undersized HGLOBAL (< 2 * sizeof(UINT_PTR)) */
    HGLOBAL tiny = GlobalAlloc(GHND, 1);
    CHECK(tiny != NULL, "tiny HGLOBAL allocated");
    lo = 0x99; hi = 0x88;
    CHECK(!UnpackDDElParam(WM_DDE_ACK, (LPARAM)tiny, &lo, &hi), "UnpackDDElParam rejects undersized HGLOBAL");
    CHECK(lo == 0 && hi == 0, "undersized UnpackDDElParam zeroes lo/hi");

    /* ReuseDDElParam on undersized HGLOBAL must reallocate instead of writing OOB */
    LPARAM reused = ReuseDDElParam((LPARAM)tiny, WM_DDE_ACK, WM_DDE_DATA, 0x1234, 0x5678);
    CHECK(reused != 0, "ReuseDDElParam reallocated undersized HGLOBAL");
    CHECK(GlobalSize((HGLOBAL)reused) >= 2 * sizeof(UINT_PTR), "Reused HGLOBAL has full size");
    lo = 0; hi = 0;
    CHECK(UnpackDDElParam(WM_DDE_DATA, reused, &lo, &hi) && lo == 0x1234 && hi == 0x5678,
          "Reused HGLOBAL unpacks exact values");
    FreeDDElParam(WM_DDE_DATA, reused);

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 4. ImmSendIMEMessageEx GlobalSize */
static void test_imm_send_ime_message_ex(void)
{
    typedef LRESULT (WINAPI *pImmSendIMEMessageExW_t)(HWND, LPARAM);
    typedef LRESULT (WINAPI *pImmSendIMEMessageExA_t)(HWND, LPARAM);
    HMODULE imm = LoadLibraryW(L"imm32.dll");
    CHECK(imm != NULL, "imm32 loaded");
    pImmSendIMEMessageExW_t fnW = (pImmSendIMEMessageExW_t)GetProcAddress(imm, "ImmSendIMEMessageExW");
    pImmSendIMEMessageExA_t fnA = (pImmSendIMEMessageExA_t)GetProcAddress(imm, "ImmSendIMEMessageExA");
    CHECK(fnW != NULL && fnA != NULL, "ImmSendIMEMessageExA/W resolved");

    HGLOBAL tiny = GlobalAlloc(GMEM_MOVEABLE, 1);
    unsigned char *tp = (unsigned char *)GlobalLock(tiny);
    *tp = 0xAB;
    GlobalUnlock(tiny);
    CHECK(fnW(NULL, (LPARAM)tiny) == 0, "ImmSendIMEMessageExW undersized returns 0");
    CHECK(fnA(NULL, (LPARAM)tiny) == 0, "ImmSendIMEMessageExA undersized returns 0");
    tp = (unsigned char *)GlobalLock(tiny);
    CHECK(*tp == 0xAB, "undersized HGLOBAL untouched");
    GlobalUnlock(tiny);
    GlobalFree(tiny);

    struct { UINT fnc; WPARAM wParam; } hdr = { 0, 0x5555 };
    HGLOBAL ok = GlobalAlloc(GMEM_MOVEABLE, sizeof(hdr));
    void *op = GlobalLock(ok);
    memcpy(op, &hdr, sizeof(hdr));
    GlobalUnlock(ok);
    fnW(NULL, (LPARAM)ok);
    op = GlobalLock(ok);
    memcpy(&hdr, op, sizeof(hdr));
    GlobalUnlock(ok);
    CHECK(hdr.wParam == 1u, "sized IMESTRUCT gets IME_RS_ERROR");
    GlobalFree(ok);
}

/* ------------------------------------------------------------------ 5. Edit clipboard GlobalSize bound */
static void test_edit_clipboard_bound(void)
{
    HWND ed = CreateWindowW(L"EDIT", L"", WS_POPUP, 0, 0, 100, 30, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(ed != NULL, "edit created");

    /* Put a non-NUL-terminated 4-WCHAR CF_UNICODETEXT block onto the clipboard */
    CHECK(OpenClipboard(ed), "OpenClipboard");
    EmptyClipboard();
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 4 * sizeof(WCHAR));
    WCHAR *p = (WCHAR *)GlobalLock(g);
    p[0] = L'W'; p[1] = L'1'; p[2] = L'3'; p[3] = L'8';
    GlobalUnlock(g);
    CHECK(SetClipboardData(CF_UNICODETEXT, g) != NULL, "SetClipboardData non-NUL");
    /* Overwrite the forced NUL terminator in-place so the HGLOBAL has no NUL within GlobalSize */
    p = (WCHAR *)GlobalLock(g);
    if (p) { p[3] = L'8'; GlobalUnlock(g); }
    CloseClipboard();

    SendMessageW(ed, WM_PASTE, 0, 0);
    WCHAR out[32] = {};
    int len = GetWindowTextW(ed, out, 32);
    CHECK(len == 4 && wcscmp(out, L"W138") == 0, "WM_PASTE bounded by GlobalSize");

    /* Test WM_COPY -> WM_PASTE round-trip */
    SetWindowTextW(ed, L"HelloCopy");
    SendMessageW(ed, EM_SETSEL, 0, -1);
    SendMessageW(ed, WM_COPY, 0, 0);
    SetWindowTextW(ed, L"");
    SendMessageW(ed, WM_PASTE, 0, 0);
    memset(out, 0, sizeof(out));
    len = GetWindowTextW(ed, out, 32);
    CHECK(len == 9 && wcscmp(out, L"HelloCopy") == 0, "WM_COPY/WM_PASTE round-trip");

    DestroyWindow(ed);
}

/* ------------------------------------------------------------------ 6a. Win32u per-thread hook marshaling */
static HANDLE g_hook_ready, g_hook_stop;
static LRESULT CALLBACK dummy_cwp_hook(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}
static DWORD WINAPI hook_thread_fn(void *arg)
{
    (void)arg;
    HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, dummy_cwp_hook, NULL, GetCurrentThreadId());
    SetEvent(g_hook_ready);
    WaitForSingleObject(g_hook_stop, 5000);
    if (hk) UnhookWindowsHookEx(hk);
    return 0;
}
static LRESULT CALLBACK poison_wp_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGED && lp) {
        ((WINDOWPOS *)lp)->x = 0xDEAD;
        return 42;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_win32u_per_thread_hook_marshaling(void)
{
    typedef LRESULT (WINAPI *pNtUserMessageCall_t)(HWND, UINT, WPARAM, LPARAM, void *, DWORD, BOOL);
    HMODULE w32u = LoadLibraryW(L"win32u.dll");
    pNtUserMessageCall_t fn = w32u ? (pNtUserMessageCall_t)GetProcAddress(w32u, "NtUserMessageCall") : NULL;
    CHECK(fn != NULL, "NtUserMessageCall resolved");
    if (!fn) return;

    WNDCLASSW wc = {};
    wc.lpfnWndProc = poison_wp_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1382PoisonWP";
    RegisterClassW(&wc);
    HWND hw = CreateWindowW(L"W1382PoisonWP", L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "poison_wp window created");

    g_hook_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_hook_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, hook_thread_fn, NULL, 0, NULL);
    WaitForSingleObject(g_hook_ready, 5000);

    /* Main thread is NOT hooked; WM_WINDOWPOSCHANGED is in-only so wndproc poisoning must not leak to caller */
    WINDOWPOS wp = {};
    wp.hwnd = hw;
    wp.x = 123;
    LRESULT r = fn(hw, WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp, NULL, 0x02b1, FALSE);
    CHECK(r == 42, "NtUserMessageCall delivered to unhooked thread");
    CHECK(wp.x == 123, "unhooked thread still marshals WM_WINDOWPOSCHANGED despite another thread's hook");

    SetEvent(g_hook_stop);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(g_hook_ready);
    CloseHandle(g_hook_stop);
    DestroyWindow(hw);
}

/* ------------------------------------------------------------------ 6b & 12. Live TEB->Peb + probe */
static void **teb_peb_slot(void)
{
    BYTE *teb = (BYTE *)NtCurrentTeb();
#ifdef _WIN64
    return (void **)(teb + 0x60);
#else
    return (void **)(teb + 0x30);
#endif
}

static LRESULT CALLBACK msgbox_cancel_cbt(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_live_peb_reads_and_probes(void)
{
    typedef BOOL (WINAPI *pNtUserModifyUserStartupInfoFlags_t)(DWORD, DWORD);
    HMODULE w32u = LoadLibraryW(L"win32u.dll");
    pNtUserModifyUserStartupInfoFlags_t mod_flags = w32u ?
        (pNtUserModifyUserStartupInfoFlags_t)GetProcAddress(w32u, "NtUserModifyUserStartupInfoFlags") : NULL;
    CHECK(mod_flags != NULL, "NtUserModifyUserStartupInfoFlags resolved");

    void **peb_slot = teb_peb_slot();
    void *orig_peb = *peb_slot;
    CHECK(orig_peb != NULL, "TEB->Peb non-NULL");

    /* Allocate a fake PEB + fake ProcessParameters */
    BYTE *fake_peb = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *fake_pp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(fake_peb && fake_pp && noacc, "VirtualAlloc for fake PEB/PP");

    memcpy(fake_peb, orig_peb, 512);
#ifdef _WIN64
    const size_t off_pp = 0x20;
    const size_t off_wf = 0xA4;
    const size_t off_maj = 0x118, off_min = 0x11C, off_bld = 0x120;
#else
    const size_t off_pp = 0x10;
    const size_t off_wf = 0x68;
    const size_t off_maj = 0x0A4, off_min = 0x0A8, off_bld = 0x0AC;
#endif
    *(void **)(fake_peb + off_pp) = fake_pp;
    *(DWORD *)(fake_pp + off_wf) = 0x0001u; /* STARTF_USESHOWWINDOW */
    *(DWORD *)(fake_peb + off_maj) = 11;
    *(DWORD *)(fake_peb + off_min) = 2;
    *(WORD *)(fake_peb + off_bld) = 27777;

    *peb_slot = fake_peb;
    /* (a) NtUserModifyUserStartupInfoFlags updates live TEB->Peb->ProcessParameters->WindowFlags */
    if (mod_flags) {
        CHECK(mod_flags(0x20u, 0x20u) == TRUE, "NtUserModifyUserStartupInfoFlags succeeded");
        CHECK((*(DWORD *)(fake_pp + off_wf) & 0x20u) == 0x20u, "WindowFlags updated in live swapped PEB");
    }
    /* (b) MessageBoxW clears STARTF_USESHOWWINDOW on live TEB->Peb even when CBT cancels creation */
    HHOOK cbt = SetWindowsHookExW(WH_CBT, msgbox_cancel_cbt, NULL, GetCurrentThreadId());
    CHECK(cbt != NULL, "WH_CBT installed for MessageBoxW");
    MessageBoxW(NULL, L"probe", L"probe", MB_OK);
    CHECK((*(DWORD *)(fake_pp + off_wf) & 0x1u) == 0, "MessageBoxW cleared STARTF_USESHOWWINDOW on live PEB");

    /* (c) PAGE_READONLY ProcessParameters must not crash either API */
    DWORD oldp = 0;
    VirtualProtect(fake_pp, 4096, PAGE_READONLY, &oldp);
    if (mod_flags) CHECK(mod_flags(0x40u, 0x40u) == TRUE, "NtUserModifyUserStartupInfoFlags survives RO PP");
    MessageBoxW(NULL, L"ro", L"ro", MB_OK);
    VirtualProtect(fake_pp, 4096, PAGE_READWRITE, &oldp);
    if (cbt) UnhookWindowsHookEx(cbt);

    /* (d) WinRT AnalyticsVersionInfo::get_DeviceFamilyVersion reads live TEB->Peb + probes safely */
    HMODULE combase = LoadLibraryW(L"combase.dll");
    if (combase) {
        typedef void *HSTRING_;
        typedef HRESULT (WINAPI *pWinCreateStr_t)(LPCWSTR, UINT32, HSTRING_ *);
        typedef HRESULT (WINAPI *pWinDelStr_t)(HSTRING_);
        typedef LPCWSTR (WINAPI *pWinGetBuf_t)(HSTRING_, UINT32 *);
        typedef HRESULT (WINAPI *pRoGetAF_t)(HSTRING_, const GUID *, void **);
        pWinCreateStr_t fn_cs = (pWinCreateStr_t)GetProcAddress(combase, "WindowsCreateString");
        pWinDelStr_t fn_ds = (pWinDelStr_t)GetProcAddress(combase, "WindowsDeleteString");
        pWinGetBuf_t fn_gb = (pWinGetBuf_t)GetProcAddress(combase, "WindowsGetStringRawBuffer");
        pRoGetAF_t fn_af = (pRoGetAF_t)GetProcAddress(combase, "RoGetActivationFactory");
        if (fn_cs && fn_ds && fn_gb && fn_af) {
            static const GUID IID_AIStatics = { 0x1d5ee066, 0x188d, 0x5ba9, { 0x43, 0x87, 0xac, 0xae, 0xb0, 0xe7, 0xe3, 0x05 } };
            struct IAVerVtbl {
                HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
                HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                HRESULT (WINAPI *get_DeviceFamily)(void *, HSTRING_ *);
                HRESULT (WINAPI *get_DeviceFamilyVersion)(void *, HSTRING_ *);
            };
            struct IAVer { struct IAVerVtbl *lpVtbl; };
            struct IAIStatVtbl {
                HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
                HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                HRESULT (WINAPI *get_VersionInfo)(void *, struct IAVer **);
                HRESULT (WINAPI *get_DeviceForm)(void *, HSTRING_ *);
            };
            struct IAIStat { struct IAIStatVtbl *lpVtbl; };

            const WCHAR *cls = L"Windows.System.Profile.AnalyticsInfo";
            HSTRING_ hcls = NULL;
            struct IAIStat *stat = NULL;
            struct IAVer *ver = NULL;
            if (SUCCEEDED(fn_cs(cls, (UINT32)wcslen(cls), &hcls)) &&
                SUCCEEDED(fn_af(hcls, &IID_AIStatics, (void **)&stat)) && stat &&
                SUCCEEDED(stat->lpVtbl->get_VersionInfo(stat, &ver)) && ver) {
                HSTRING_ hs = NULL;
                CHECK(SUCCEEDED(ver->lpVtbl->get_DeviceFamilyVersion(ver, &hs)) && hs != NULL,
                      "AnalyticsVersionInfo::get_DeviceFamilyVersion with swapped PEB");
                if (hs) {
                    LPCWSTR raw = fn_gb(hs, NULL);
                    uint64_t val = 0;
                    for (const WCHAR *q = raw; q && *q >= L'0' && *q <= L'9'; q++) val = val * 10 + (uint64_t)(*q - L'0');
                    CHECK(((val >> 48) & 0xFFFFu) == 11 && ((val >> 32) & 0xFFFFu) == 2 && ((val >> 16) & 0xFFFFu) == 27777,
                          "AnalyticsVersionInfo reflected swapped live TEB->Peb OS version");
                    fn_ds(hs);
                }
                /* Also test PAGE_NOACCESS PEB -> safe fallback, no crash */
                *peb_slot = noacc;
                hs = NULL;
                CHECK(SUCCEEDED(ver->lpVtbl->get_DeviceFamilyVersion(ver, &hs)) && hs != NULL,
                      "AnalyticsVersionInfo survives NOACCESS PEB");
                if (hs) fn_ds(hs);
                *peb_slot = fake_peb;
                ver->lpVtbl->Release(ver);
            }
            if (stat) stat->lpVtbl->Release(stat);
            if (hcls) fn_ds(hcls);
        }
    }

    /* (e) PAGE_NOACCESS TEB->Peb must not crash NtUserModifyUserStartupInfoFlags */
    *peb_slot = noacc;
    if (mod_flags) CHECK(mod_flags(0x80u, 0x80u) == TRUE, "NtUserModifyUserStartupInfoFlags survives NOACCESS PEB");
    *peb_slot = orig_peb;

    VirtualFree(fake_peb, 0, MEM_RELEASE);
    VirtualFree(fake_pp, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 7. User object LABEL SD + protected dup */
static void test_user_obj_label_sd_and_protected_dup(void)
{
    /* (a0) CreateDesktopW with mandatory label in SECURITY_ATTRIBUTES preserves label ACE */
    PSECURITY_DESCRIPTOR sd_init = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;;NW;;;LW)", SDDL_REVISION_1, &sd_init, NULL),
          "ConvertStringSD init label");
    SECURITY_ATTRIBUTES sa_init = { sizeof(sa_init), sd_init, FALSE };
    HDESK hInitDesk = CreateDesktopW(L"W1382LabelInitDesk", NULL, NULL, 0, GENERIC_ALL | READ_CONTROL, &sa_init);
    CHECK(hInitDesk != NULL, "CreateDesktopW with SA mandatory label succeeded");
    if (hInitDesk) {
        BYTE ibuf[512];
        DWORD ineed = 0, si_lab = LABEL_SECURITY_INFORMATION;
        CHECK(GetUserObjectSecurity(hInitDesk, &si_lab, ibuf, sizeof(ibuf), &ineed),
              "GetUserObjectSecurity(LABEL) on SA-initialized desktop");
        BOOL ipres = FALSE, idef = FALSE;
        PACL isacl = NULL;
        CHECK(GetSecurityDescriptorSacl((PSECURITY_DESCRIPTOR)ibuf, &ipres, &isacl, &idef) &&
              ipres && isacl && isacl->AceCount >= 1,
              "SA mandatory label ACE preserved on CreateDesktopW");
        if (isacl && isacl->AceCount >= 1) {
            ACE_HEADER *iah = NULL;
            CHECK(GetAce(isacl, 0, (void **)&iah) && iah && iah->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE,
                  "SA-initialized ACE is SYSTEM_MANDATORY_LABEL_ACE_TYPE");
        }
        CHECK(CloseDesktop(hInitDesk), "CloseDesktop(hInitDesk)");
    }
    LocalFree(sd_init);

    HDESK hDesk = CreateDesktopW(L"W1382TestDesk", NULL, NULL, 0, GENERIC_ALL | WRITE_OWNER | READ_CONTROL, NULL);
    CHECK(hDesk != NULL, "CreateDesktopW succeeded");
    if (!hDesk) return;

    /* (a) Set LABEL_SECURITY_INFORMATION (0x10) and verify round-trip */
    PSECURITY_DESCRIPTOR sd_low = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;;NW;;;LW)", SDDL_REVISION_1, &sd_low, NULL),
          "ConvertStringSD low label");
    DWORD si_label = LABEL_SECURITY_INFORMATION;
    CHECK(SetUserObjectSecurity(hDesk, &si_label, sd_low), "SetUserObjectSecurity(LABEL)");

    BYTE qbuf[512];
    DWORD needed = 0;
    CHECK(GetUserObjectSecurity(hDesk, &si_label, qbuf, sizeof(qbuf), &needed), "GetUserObjectSecurity(LABEL)");
    BOOL pres = FALSE, def = FALSE;
    PACL sacl = NULL;
    CHECK(GetSecurityDescriptorSacl((PSECURITY_DESCRIPTOR)qbuf, &pres, &sacl, &def) && pres && sacl && sacl->AceCount >= 1,
          "mandatory label ACE preserved");
    if (sacl && sacl->AceCount >= 1) {
        ACE_HEADER *ah = NULL;
        CHECK(GetAce(sacl, 0, (void **)&ah) && ah && ah->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE,
              "ACE is SYSTEM_MANDATORY_LABEL_ACE_TYPE");
    }

    /* Update DACL alone — mandatory label MUST stay intact */
    PSECURITY_DESCRIPTOR sd_dacl = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &sd_dacl, NULL),
          "ConvertStringSD DACL");
    DWORD si_dacl = DACL_SECURITY_INFORMATION;
    CHECK(SetUserObjectSecurity(hDesk, &si_dacl, sd_dacl), "SetUserObjectSecurity(DACL)");
    needed = 0;
    CHECK(GetUserObjectSecurity(hDesk, &si_label, qbuf, sizeof(qbuf), &needed), "GetUserObjectSecurity(LABEL after DACL)");
    pres = FALSE; sacl = NULL;
    CHECK(GetSecurityDescriptorSacl((PSECURITY_DESCRIPTOR)qbuf, &pres, &sacl, &def) && pres && sacl && sacl->AceCount >= 1,
          "mandatory label survived DACL update");
    LocalFree(sd_low);
    LocalFree(sd_dacl);

    /* (b) Protected user-object handle with DUPLICATE_CLOSE_SOURCE: fail cleanly, zero leak on rollback */
    CHECK(SetHandleInformation(hDesk, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "SetHandleInformation PROTECT_FROM_CLOSE on desktop");
    HANDLE self = GetCurrentProcess();
    for (int i = 0; i < 70; i++) {
        HANDLE dup = (HANDLE)(uintptr_t)0x1234;
        BOOL ok = DuplicateHandle(self, hDesk, self, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        CHECK(!ok && dup == NULL && GetLastError() == ERROR_INVALID_HANDLE,
              "protected user-obj dup+close_source fails without leaking handle slots");
    }
    BOOL close_only = DuplicateHandle(self, hDesk, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
    CHECK(!close_only && GetLastError() == ERROR_INVALID_HANDLE,
          "protected user-obj close-only dup fails");

    /* Verify hDesk is still live and handle table didn't leak (can duplicate normally) */
    HANDLE dup_ok = NULL;
    CHECK(DuplicateHandle(self, hDesk, self, &dup_ok, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup_ok != NULL,
          "normal dup still works after 70 rolled-back attempts");
    CloseHandle(dup_ok);
    CHECK(SetHandleInformation(hDesk, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "clear PROTECT_FROM_CLOSE");
    CHECK(CloseDesktop(hDesk), "CloseDesktop");
}

/* ------------------------------------------------------------------ 8. Shell legacy pseudo handles */
static void test_shell_legacy_pseudo_reject(void)
{
    typedef BOOL (WINAPI *pSetFgRedir_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pSetObjCap_t)(HANDLE, DWORD, BOOL, DWORD);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pSetFgRedir_t fn_fg = (pSetFgRedir_t)GetProcAddress(u32, "SetForegroundRedirectionForActivationObject");
    pSetObjCap_t fn_cap = (pSetObjCap_t)GetProcAddress(u32, "SetUserObjectCapability");
    CHECK(fn_fg != NULL && fn_cap != NULL, "shell legacy APIs resolved");
    if (!fn_fg || !fn_cap) return;

    const INT_PTR pseudos[] = { -1, -2, -4, -5, -6 };
    for (size_t i = 0; i < sizeof(pseudos) / sizeof(pseudos[0]); i++) {
        HANDLE ph = (HANDLE)pseudos[i];
        CHECK(!fn_fg(ph, GetCurrentProcessId()) && GetLastError() == ERROR_INVALID_HANDLE,
              "SetForegroundRedirection rejects pseudo handle");
        CHECK(!fn_cap(ph, 1, TRUE, 0) && GetLastError() == ERROR_INVALID_HANDLE,
              "SetUserObjectCapability rejects pseudo handle");
    }
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(fn_fg(ev, GetCurrentProcessId()) == TRUE, "SetForegroundRedirection accepts real event");
    CHECK(fn_fg(ev, 0) == TRUE, "SetForegroundRedirection clears real event");
    CHECK(fn_cap(ev, 1, TRUE, 0) == TRUE, "SetUserObjectCapability accepts real event");
    CloseHandle(ev);
}

/* ------------------------------------------------------------------ 9. GetScrollInfo writable probe */
static void test_scrollbar_getscrollinfo_probe(void)
{
    HWND hw = CreateWindowW(L"STATIC", L"", WS_POPUP | WS_VSCROLL, 0, 0, 100, 100,
                            NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "scroll window created");
    SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_PAGE | SIF_POS, 0, 200, 25, 40, 0 };
    SetScrollInfo(hw, SB_VERT, &si, FALSE);

    /* (a) PAGE_READONLY output buffer must fail with ERROR_NOACCESS, not crash */
    SCROLLINFO *ro = (SCROLLINFO *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ro->cbSize = sizeof(SCROLLINFO);
    ro->fMask = SIF_ALL;
    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    SetLastError(0);
    CHECK(!GetScrollInfo(hw, SB_VERT, ro) && GetLastError() == ERROR_NOACCESS,
          "GetScrollInfo rejects PAGE_READONLY buffer with ERROR_NOACCESS");
    VirtualFree(ro, 0, MEM_RELEASE);

    /* (b) Legacy 24-byte struct right before a PAGE_NOACCESS guard page must work without OOB write */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
    SCROLLINFO *short_si = (SCROLLINFO *)(pages + 4096 - (sizeof(SCROLLINFO) - sizeof(int)));
    short_si->cbSize = sizeof(SCROLLINFO) - sizeof(int);
    short_si->fMask = SIF_ALL;
    CHECK(GetScrollInfo(hw, SB_VERT, short_si), "24-byte GetScrollInfo right before guard page succeeds");
    CHECK(short_si->nMin == 0 && short_si->nMax == 200 && short_si->nPage == 25 && short_si->nPos == 40,
          "24-byte GetScrollInfo returned exact values");
    VirtualFree(pages, 0, MEM_RELEASE);

    DestroyWindow(hw);
}

/* ------------------------------------------------------------------ 10. STROBJ_bGetAdvanceWidths mul overflow */
static void test_strobj_advance_widths_overflow(void)
{
    typedef BOOL (WINAPI *pSTROBJ_bGetAdvanceWidths_t)(void *, ULONG, ULONG, void *);
    HMODULE gdi = LoadLibraryW(L"gdi32.dll");
    pSTROBJ_bGetAdvanceWidths_t fn = gdi ? (pSTROBJ_bGetAdvanceWidths_t)GetProcAddress(gdi, "STROBJ_bGetAdvanceWidths") : NULL;
    if (!fn) {
        HMODULE gdi_full = LoadLibraryW(L"gdi32full.dll");
        if (gdi_full) fn = (pSTROBJ_bGetAdvanceWidths_t)GetProcAddress(gdi_full, "STROBJ_bGetAdvanceWidths");
    }
    CHECK(fn != NULL, "STROBJ_bGetAdvanceWidths resolved");
    if (!fn) return;

    BYTE buf[64];
    memset(buf, 0x5A, sizeof(buf));
    /* On i386, 0x10000001u * 16u wraps in 32-bit size_t to 16 bytes! Must NOT zero buf. */
    CHECK(fn(NULL, 0, 0x10000001u, buf) == FALSE, "STROBJ_bGetAdvanceWidths returns FALSE on overflow");
    CHECK(buf[0] == 0x5A && buf[15] == 0x5A, "overflow count did not wrap and zero buffer");
}

/* ------------------------------------------------------------------ 11. wldap32 connect smoke */
static void test_wldap32_connect_smoke(void)
{
    typedef void *(__cdecl *p_ldap_initA_t)(const char *, ULONG);
    typedef ULONG (__cdecl *p_ldap_connect_t)(void *, void *);
    typedef ULONG (__cdecl *p_ldap_unbind_t)(void *);
    HMODULE wldap = LoadLibraryW(L"wldap32.dll");
    CHECK(wldap != NULL, "wldap32 loaded");
    if (!wldap) return;
    p_ldap_initA_t initA = (p_ldap_initA_t)GetProcAddress(wldap, "ldap_initA");
    p_ldap_connect_t conn = (p_ldap_connect_t)GetProcAddress(wldap, "ldap_connect");
    p_ldap_unbind_t unbind = (p_ldap_unbind_t)GetProcAddress(wldap, "ldap_unbind");
    CHECK(initA && conn && unbind, "wldap32 exports resolved");
    if (!initA || !conn || !unbind) return;

    void *ld = initA("127.0.0.1", 1);
    CHECK(ld != NULL, "ldap_initA succeeded");
    struct { LONG tv_sec; LONG tv_usec; } tv = { 0, 200000 };
    ULONG rc = conn(ld, &tv);
    CHECK(rc == 0x51 /* LDAP_SERVER_DOWN */, "ldap_connect to closed port fails cleanly with LDAP_SERVER_DOWN");
    unbind(ld);
}

int main(void)
{
    test_combobox_edit_sub_destroy();
    test_findreplace_destroy_reentrant();
    test_dde_lparam_bounds_and_probe();
    test_imm_send_ime_message_ex();
    test_edit_clipboard_bound();
    test_win32u_per_thread_hook_marshaling();
    test_live_peb_reads_and_probes();
    test_user_obj_label_sd_and_protected_dup();
    test_shell_legacy_pseudo_reject();
    test_scrollbar_getscrollinfo_probe();
    test_strobj_advance_widths_overflow();
    test_wldap32_connect_smoke();

    if (g_fails) {
        printf("WAVE_1382_P4_UI_IMM_DDE FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1382_P4_UI_IMM_DDE OK\n");
    return 0;
}
