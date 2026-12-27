/* Wave 845 regression test:
 * Part A (tracked review follow-ups):
 *   - rev-824: NtRaiseException strips dangling CONTEXT_XSTATE from plain stack copy; i386/x64 SetXStateFeaturesMask
 *   - rev-830: DuplicateHandle(DUPLICATE_CLOSE_SOURCE) strips low-2-bit tag bits from returned handle
 *   - rev-832: SetWindowLong(GWL_STYLE/GWL_EXSTYLE) sends WM_STYLECHANGING/ED on unchanged style; EndDialog enables reparented parent
 *   - rev-836: OutputDebugString with debugger replying DBG_EXCEPTION_NOT_HANDLED raises once to VEH without duplicate debug event
 * Part B (reg, regedit, uxtheme conformance):
 *   - reg.exe add (trailing backslashes, default value init, REG_DWORD_BIG_ENDIAN), import (Win3.1/escapes/dword ws/hex continuation), export (embedded NUL truncation)
 *   - uxtheme OpenThemeData/CloseThemeData/GetWindowTheme/SetWindowTheme, IsThemePartDefined, GetThemeTransitionDuration,
 *     GetThemeBackgroundRegion, GetThemeFont, GetCurrentThemeName, BufferedPaint, EnableThemeDialogTexture, immersive ordinals #96/#100. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <uxtheme.h>
#include <vssym32.h>
#include <stdio.h>
#include <string.h>

#ifndef E_PROP_ID_UNSUPPORTED
#define E_PROP_ID_UNSUPPORTED ((HRESULT)0x80070490L)
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err 0x%lx)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CHECKX(e, w) do { long long v_ = (long long)(e), w_ = (long long)(w); if (v_ != w_) { fprintf(stderr, "FAIL line %d: %s = %lld (0x%llx), want %lld (0x%llx)\n", __LINE__, #e, v_, (unsigned long long)v_, w_, (unsigned long long)w_); fails++; } } while (0)
#ifdef __i386__
/* i386 RtlCaptureContext reports the caller's caller (EBP chain, like Windows): the resume-after-capture tests
 * capture through this framed helper so a continue lands right after the call (noipa: callers assume a full clobber) */
__attribute__((noipa, optimize("no-omit-frame-pointer"))) static void capture_here(CONTEXT *c) { RtlCaptureContext(c); }
#define RtlCaptureContext capture_here
#endif

/* ---- Part A: rev-836 OutputDebugString DBG_EXCEPTION_NOT_HANDLED child ---- */
static volatile LONG g_veh_ods_hits;
static LONG CALLBACK ods_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x40010006u /* DBG_PRINTEXCEPTION_C */ &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        const char *s = (const char *)ep->ExceptionRecord->ExceptionInformation[1];
        if (s && strcmp(s, "w845-ods-unhandled") == 0) {
            InterlockedIncrement(&g_veh_ods_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_ods_child(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, ods_veh);
    if (!vh) return 90;
    OutputDebugStringA("w845-ods-unhandled");
    RemoveVectoredExceptionHandler(vh);
    return g_veh_ods_hits == 1 ? 42 : (int)(100 + g_veh_ods_hits);
}

static void test_rev836_ods_not_handled(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH) > 0);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --ods-child", exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;
    int ods_events = 0;
    for (;;) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 10000)) { fails++; break; }
        DWORD cont = DBG_CONTINUE;
        if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
            ods_events++;
            cont = DBG_EXCEPTION_NOT_HANDLED;
        } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            if (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT)
                cont = DBG_EXCEPTION_NOT_HANDLED;
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &code));
    CHECKX(ods_events, 1);
    CHECKX(code, 42);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- Part A: rev-824 XState & NtRaiseException ---- */
static volatile LONG g_raise_veh_ok;
static LONG CALLBACK raise_xstate_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0008450u) {
        /* Win11 26100 (run18/p25_sweep264_win26100_x64.tsv, RUN18 CB.2/CK.1):
         * NtRaiseException delivers a full CONTEXT_EX/XSTATE with CONTEXT_XSTATE (0x40) set. */
        if ((ep->ContextRecord->ContextFlags & 0x40u) != 0)
            InterlockedIncrement(&g_raise_veh_ok);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_rev824_xstate(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    BOOL (WINAPI *pSetMask)(CONTEXT *, DWORD64) = (void *)GetProcAddress(k32, "SetXStateFeaturesMask");
    BOOL (WINAPI *pGetMask)(CONTEXT *, DWORD64 *) = (void *)GetProcAddress(k32, "GetXStateFeaturesMask");
    LONG (WINAPI *pNtRaise)(EXCEPTION_RECORD *, CONTEXT *, BOOLEAN) = (void *)GetProcAddress(ntd, "NtRaiseException");
    CHECK(pSetMask && pGetMask && pNtRaise);
    if (pSetMask && pGetMask) {
        CONTEXT c;
        memset(&c, 0, sizeof c);
#ifdef _WIN64
        c.ContextFlags = CONTEXT_AMD64;
        CHECK(pSetMask(&c, 1));
        CHECKX(c.ContextFlags, CONTEXT_AMD64 | 0x8u);
#else
        c.ContextFlags = CONTEXT_i386;
        CHECK(pSetMask(&c, 1));
        CHECKX(c.ContextFlags, CONTEXT_i386 | 0x20u);
#endif
        DWORD64 m = 0;
        CHECK(pGetMask(&c, &m) && (m & 3) == 3);
    }
    if (pNtRaise) {
        /* Win11 26100 W19-58 (run18/p25_sweep264_win26100_x64.tsv, RUN18 CB.2/CK.1):
         * a plain CONTEXT with 0x40 (CONTEXT_XSTATE) and no valid CONTEXT_EX behind it (0xCC or 0x00)
         * returns STATUS_INVALID_PARAMETER (0xC000000D) and invokes no handler. */
        struct { CONTEXT ctx; BYTE poison[64]; } s;
        EXCEPTION_RECORD rec = {};
        rec.ExceptionCode = 0xE0008450u;
        PVOID vh = AddVectoredExceptionHandler(1, raise_xstate_veh);
        CHECK(vh != NULL);
        for (int fill = 0; fill < 2; fill++) {
            memset(&s, fill ? 0x00 : 0xCC, sizeof s);
            g_raise_veh_ok = 0;
            volatile int resumed = 0;
            LONG st = 0;
            RtlCaptureContext(&s.ctx);
            if (!resumed) {
                resumed = 1;
                s.ctx.ContextFlags |= 0x40u;
                st = pNtRaise(&rec, &s.ctx, TRUE);
            }
            CHECKX(st, (LONG)0xC000000Du);
            CHECKX(g_raise_veh_ok, 0);
        }
        /* With a valid InitializeContext-built CONTEXT_EX/XSTATE, NtRaiseException dispatches to VEH
         * with CONTEXT_XSTATE (0x40) set and resumes cleanly. */
        BOOL (WINAPI *pInitCtx)(PVOID, DWORD, PCONTEXT *, PDWORD) = (void *)GetProcAddress(k32, "InitializeContext");
        CHECK(pInitCtx != NULL);
        if (pInitCtx) {
            DWORD xs_len = 0;
            pInitCtx(NULL, CONTEXT_FULL | 0x40u, NULL, &xs_len);
            if (xs_len >= sizeof(CONTEXT) && xs_len <= 8192) {
                BYTE xbuf[8192];
                PCONTEXT xctx = NULL;
                CHECK(pInitCtx(xbuf, CONTEXT_FULL | 0x40u, &xctx, &xs_len) && xctx != NULL);
                if (xctx) {
                    g_raise_veh_ok = 0;
                    volatile int resumed = 0;
                    RtlCaptureContext(xctx);
                    if (!resumed) {
                        resumed = 1;
                        xctx->ContextFlags |= 0x40u;
                        pNtRaise(&rec, xctx, TRUE);
                    }
                    CHECKX(g_raise_veh_ok, 1);
                }
            }
        }
        RemoveVectoredExceptionHandler(vh);
    }
}

/* ---- Part A: rev-830 DuplicateHandle tagged handle ---- */
static void test_rev830_dup_tagged(void)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL && (((ULONG_PTR)ev & 3) == 0));
    HANDLE tagged = (HANDLE)((ULONG_PTR)ev | 3);
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), tagged, GetCurrentProcess(), &dup, 0, FALSE,
                          DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECK(((ULONG_PTR)dup & 3) == 0);
    CHECK(dup == ev);
    CHECK(SetEvent(dup));
    CHECKX(WaitForSingleObject(dup, 0), WAIT_OBJECT_0);
    CHECK(CloseHandle(dup));
}

/* ---- Part A: rev-832 style notify + EndDialog reparented parent ---- */
static int g_style_changing, g_style_changed;
static LRESULT CALLBACK style_wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_STYLECHANGING) g_style_changing++;
    else if (m == WM_STYLECHANGED) g_style_changed++;
    return DefWindowProcW(h, m, wp, lp);
}
static INT_PTR CALLBACK empty_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)m; (void)wp; (void)lp;
    return FALSE;
}
static void test_rev832_style_and_dialog(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = style_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W845StyleCls";
    CHECK(RegisterClassW(&wc) != 0);
    HWND w = CreateWindowExW(0, L"W845StyleCls", L"w", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);
    LONG st = GetWindowLongW(w, GWL_STYLE);
    LONG ex = GetWindowLongW(w, GWL_EXSTYLE);
    g_style_changing = g_style_changed = 0;
    SetWindowLongW(w, GWL_STYLE, st);
    CHECKX(g_style_changing, 1);
    CHECKX(g_style_changed, 1);
    g_style_changing = g_style_changed = 0;
    SetWindowLongW(w, GWL_EXSTYLE, ex);
    CHECKX(g_style_changing, 1);
    CHECKX(g_style_changed, 1);

    /* Non-WS_CHILD dialog reparented via SetParent: EndDialog re-enables its parent (GWLP_HWNDPARENT) */
    struct { DLGTEMPLATE dt; WORD m, c, t; } tpl = {};
    tpl.dt.style = WS_POPUP;
    tpl.dt.cx = 30; tpl.dt.cy = 30;
    HWND dlg = CreateDialogIndirectParamW(wc.hInstance, &tpl.dt, NULL, empty_dlg_proc, 0);
    CHECK(dlg != NULL);
    SetParent(dlg, w);
    EnableWindow(w, FALSE);
    CHECK(!IsWindowEnabled(w));
    CHECK(EndDialog(dlg, 7));
    CHECK(IsWindowEnabled(w));
    DestroyWindow(dlg);
    DestroyWindow(w);
}

/* ---- Part B: reg.exe & regedit parser/exporter ---- */
static DWORD run_cmd_w(const WCHAR *cmdline)
{
    WCHAR buf[1024];
    lstrcpynW(buf, cmdline, 1024);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 999;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD rc = 998;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return rc;
}

static void write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        CHECK(WriteFile(f, data, len, &w, NULL) && w == len);
        CloseHandle(f);
    }
}

static void test_reg_and_regedit(void)
{
    const WCHAR *base = L"Software\\TitaniaWave845Test";
    RegDeleteTreeW(HKEY_CURRENT_USER, base);

    /* Trailing double backslash and root trailing backslash rejected */
    CHECKX(run_cmd_w(L"reg.exe add HKCU\\Software\\TitaniaWave845Test\\Bad\\\\ /f"), 1);
    CHECKX(run_cmd_w(L"reg.exe add HKCU\\ /v W845Bad /t REG_SZ /d x /f"), 1);

    /* reg add KEY /f initializes (Default) to empty REG_SZ */
    CHECKX(run_cmd_w(L"reg.exe add HKCU\\Software\\TitaniaWave845Test\\DefInit /f"), 0);
    HKEY hk = NULL;
    CHECKX(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave845Test\\DefInit", 0, KEY_READ, &hk), ERROR_SUCCESS);
    if (hk) {
        DWORD t = 99, cb = 16; WCHAR val[8] = { 'X', 0 };
        CHECKX(RegQueryValueExW(hk, NULL, NULL, &t, (BYTE *)val, &cb), ERROR_SUCCESS);
        CHECKX(t, REG_SZ);
        CHECKX(cb, 2);
        CHECKX(val[0], 0);
        RegCloseKey(hk);
    }

    /* REG_DWORD_BIG_ENDIAN stored in host byte order as Windows reg.exe */
    CHECKX(run_cmd_w(L"reg.exe add HKCU\\Software\\TitaniaWave845Test /v BE /t REG_DWORD_BIG_ENDIAN /d 456 /f"), 0);
    CHECKX(RegOpenKeyExW(HKEY_CURRENT_USER, base, 0, KEY_READ, &hk), ERROR_SUCCESS);
    if (hk) {
        DWORD t = 0, v = 0, cb = sizeof v;
        CHECKX(RegQueryValueExW(hk, L"BE", NULL, &t, (BYTE *)&v, &cb), ERROR_SUCCESS);
        CHECKX(t, REG_DWORD_BIG_ENDIAN);
        CHECKX(v, 456);
        RegCloseKey(hk);
    }

    /* reg import: reject leading blank line before REGEDIT4 */
    WCHAR tmp[MAX_PATH], regp[MAX_PATH], expp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(regp, MAX_PATH, L"%lsw845_badhdr.reg", tmp);
    const char *bad_hdr = "\nREGEDIT4\n\n[HKEY_CURRENT_USER\\Software\\TitaniaWave845Test]\n\"Bad\"=\"1\"\n";
    write_file_bytes(regp, bad_hdr, (DWORD)strlen(bad_hdr));
    WCHAR cmd[1024];
    swprintf(cmd, 1024, L"reg.exe import \"%ls\"", regp);
    CHECKX(run_cmd_w(cmd), 1);
    DeleteFileW(regp);

    /* reg import: dword leading spaces, hex continuation with ;comment & blank line, reject bad \0 escape & bare \ continuation */
    swprintf(regp, MAX_PATH, L"%lsw845_good.reg", tmp);
    const char *good_reg =
        "REGEDIT4\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\TitaniaWave845Test]\r\n"
        "\"DwWs\"=dword:  0000002a\r\n"
        "\"BadEsc\"=\"\\0\"\r\n"
        "\"GoodEsc\"=\"\\\\0\"\r\n"
        "\"BadCont\"=hex:11,22,\\\r\n"
        "  \\\r\n"
        "  33,44\r\n"
        "\"Multi\"=hex(7):41,42,\\\r\n"
        "  ;comment\r\n"
        "\r\n"
        "  43,00,00\r\n"
        "\"EmbNul\"=hex(1):61,62,00,63,64,00\r\n";
    write_file_bytes(regp, good_reg, (DWORD)strlen(good_reg));
    swprintf(cmd, 1024, L"reg.exe import \"%ls\"", regp);
    CHECKX(run_cmd_w(cmd), 0);
    DeleteFileW(regp);

    CHECKX(RegOpenKeyExW(HKEY_CURRENT_USER, base, 0, KEY_READ, &hk), ERROR_SUCCESS);
    if (hk) {
        DWORD t = 0, v = 0, cb = sizeof v;
        CHECKX(RegQueryValueExW(hk, L"DwWs", NULL, &t, (BYTE *)&v, &cb), ERROR_SUCCESS);
        CHECKX(t, REG_DWORD); CHECKX(v, 0x2a);
        CHECKX(RegQueryValueExW(hk, L"BadEsc", NULL, NULL, NULL, NULL), ERROR_FILE_NOT_FOUND);
        CHECKX(RegQueryValueExW(hk, L"BadCont", NULL, NULL, NULL, NULL), ERROR_FILE_NOT_FOUND);
        WCHAR buf[32] = {}; cb = sizeof buf;
        CHECKX(RegQueryValueExW(hk, L"GoodEsc", NULL, &t, (BYTE *)buf, &cb), ERROR_SUCCESS);
        CHECK(lstrcmpW(buf, L"\\0") == 0);
        memset(buf, 0xCC, sizeof buf); cb = sizeof buf;
        CHECKX(RegQueryValueExW(hk, L"Multi", NULL, &t, (BYTE *)buf, &cb), ERROR_SUCCESS);
        CHECKX(t, REG_MULTI_SZ); CHECKX(cb, 10);
        CHECK(buf[0] == 'A' && buf[1] == 'B' && buf[2] == 'C' && buf[3] == 0 && buf[4] == 0);
        RegCloseKey(hk);
    }

    /* reg export truncates REG_SZ with embedded NUL at first NUL */
    swprintf(expp, MAX_PATH, L"%lsw845_exp.reg", tmp);
    swprintf(cmd, 1024, L"reg.exe export HKCU\\Software\\TitaniaWave845Test \"%ls\" /y", expp);
    CHECKX(run_cmd_w(cmd), 0);
    HANDLE ef = CreateFileW(expp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ef != INVALID_HANDLE_VALUE);
    if (ef != INVALID_HANDLE_VALUE) {
        WCHAR ebuf[2048] = {}; DWORD nr = 0;
        CHECK(ReadFile(ef, ebuf, sizeof(ebuf) - 2, &nr, NULL) && nr > 4);
        CloseHandle(ef);
        CHECK(wcsstr(ebuf + 1, L"\"EmbNul\"=\"ab\"") != NULL);
    }
    DeleteFileW(expp);

    /* Win3.1 REGEDIT header format */
    swprintf(regp, MAX_PATH, L"%lsw845_v31.reg", tmp);
    const char *v31 = "REGEDIT\r\nHKEY_CLASSES_ROOT\\TitaniaWave845V31 = HelloV31\r\n";
    write_file_bytes(regp, v31, (DWORD)strlen(v31));
    swprintf(cmd, 1024, L"reg.exe import \"%ls\"", regp);
    CHECKX(run_cmd_w(cmd), 0);
    DeleteFileW(regp);
    if (RegOpenKeyExW(HKEY_CLASSES_ROOT, L"TitaniaWave845V31", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        WCHAR buf[32] = {}; DWORD cb = sizeof buf, t = 0;
        CHECKX(RegQueryValueExW(hk, NULL, NULL, &t, (BYTE *)buf, &cb), ERROR_SUCCESS);
        CHECK(lstrcmpW(buf, L"HelloV31") == 0);
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CLASSES_ROOT, L"TitaniaWave845V31");
    } else {
        fails++;
    }

    RegDeleteTreeW(HKEY_CURRENT_USER, base);
}

/* ---- Part B: uxtheme ---- */
static void test_uxtheme(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL);
    if (!ux) return;

    /* NULL error codes */
    SetLastError(0xdeadbeef);
    CHECK(OpenThemeData(NULL, NULL) == NULL && GetLastError() == (DWORD)E_POINTER);
    SetLastError(0xdeadbeef);
    CHECK(GetWindowTheme(NULL) == NULL && GetLastError() == (DWORD)E_HANDLE);
    CHECKX(SetWindowTheme(NULL, NULL, NULL), (HRESULT)E_HANDLE);

    /* GetCurrentThemeName cap==0 returns S_OK */
    WCHAR tname[8];
    CHECKX(GetCurrentThemeName(tname, 0, NULL, 0, NULL, 0), S_OK);

    /* BufferedPaint NULL error codes */
    RGBQUAD *bits = NULL; int row = 0; RECT rc = {};
    CHECKX(BufferedPaintClear(NULL, NULL), E_FAIL);
    CHECKX(GetBufferedPaintTargetRect(NULL, NULL), E_POINTER);
    CHECKX(GetBufferedPaintTargetRect(NULL, &rc), E_FAIL);
    CHECKX(GetBufferedPaintBits(NULL, NULL, &row), E_POINTER);
    CHECKX(GetBufferedPaintBits(NULL, &bits, &row), E_FAIL);

    /* OpenThemeData subapp + double CloseThemeData + GetWindowTheme retention */
    HWND hw = CreateWindowA("Static", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);
    CHECKX(SetWindowTheme(hw, L"explorer", NULL), S_OK);
    SetLastError(0);
    CHECK(OpenThemeData(hw, L"explorer::treeview") == NULL && GetLastError() == (DWORD)E_PROP_ID_UNSUPPORTED);
    CHECKX(SetWindowTheme(hw, NULL, NULL), S_OK);
    CHECK(OpenThemeData(hw, L"dead::beef;explorer::treeview") == NULL && GetLastError() == (DWORD)E_PROP_ID_UNSUPPORTED);

    HTHEME ht = OpenThemeData(hw, L"Button");
    CHECK(ht != NULL);
    CHECK(GetWindowTheme(hw) == ht);

    /* IsThemePartDefined */
    SetLastError(0);
    CHECK(!IsThemePartDefined(NULL, 0, 0) && GetLastError() == (DWORD)E_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(IsThemePartDefined(ht, BP_PUSHBUTTON, 0) && GetLastError() == 0);
    CHECK(!IsThemePartDefined(ht, BP_PUSHBUTTON, PBS_NORMAL) && GetLastError() == 0);
    CHECK(!IsThemePartDefined(ht, 0xdeadbeef, 0) && GetLastError() == 0);

    /* GetThemeTransitionDuration & GetThemeIntList */
    DWORD dur = 0xdeadbeef;
    CHECKX(GetThemeTransitionDuration(ht, BP_PUSHBUTTON, 0, 1, TMT_TRANSITIONDURATIONS, &dur), E_INVALIDARG);
    CHECKX(dur, 0xdeadbeef);
    CHECKX(GetThemeTransitionDuration(ht, BP_PUSHBUTTON, 1, 2, TMT_TRANSITIONDURATIONS, NULL), E_INVALIDARG);
    INTLIST il = {};
    CHECKX(GetThemeIntList(ht, BP_PUSHBUTTON, 0, TMT_TRANSITIONDURATIONS, &il), S_OK);
    CHECKX(il.iValueCount, 37);
    CHECKX(il.iValues[0], 6);
    CHECKX(GetThemeTransitionDuration(ht, BP_PUSHBUTTON, 1, 2, TMT_TRANSITIONDURATIONS, &dur), S_OK);
    CHECKX(dur, il.iValues[1 + 6 * 0 + 1]);
    CHECKX(GetThemeTransitionDuration(ht, BP_GROUPBOX, 1, 2, TMT_TRANSITIONDURATIONS, &dur), E_PROP_ID_UNSUPPORTED);

    /* Double CloseThemeData (Win11 26100 returns E_HANDLE) + GetWindowTheme retention */
    CHECKX(CloseThemeData(ht), S_OK);
    CHECKX(CloseThemeData(ht), E_HANDLE);
    CHECK(GetWindowTheme(hw) == ht);

    /* Rebar RP_BAND BT_NONE + GetThemeBackgroundRegion E_UNEXPECTED */
    HTHEME hr_bar = OpenThemeData(hw, L"Rebar");
    CHECK(hr_bar != NULL);
    int bg = -1;
    CHECKX(GetThemeEnumValue(hr_bar, RP_BAND, 0, TMT_BGTYPE, &bg), S_OK);
    CHECKX(bg, BT_NONE);
    RECT r10 = { 0, 0, 10, 10 };
    HRGN rgn = (HRGN)(ULONG_PTR)0xdeadbeef;
    CHECKX(GetThemeBackgroundRegion(hr_bar, NULL, RP_BAND, 0, &r10, &rgn), E_UNEXPECTED);
    CHECK(rgn == (HRGN)(ULONG_PTR)0xdeadbeef);
    CloseThemeData(hr_bar);

    /* Taskdialog / Tooltip 12pt font */
    HDC hdc = GetDC(hw);
    HTHEME htd = OpenThemeData(hw, L"Taskdialog");
    CHECK(htd != NULL);
    LOGFONTW lf = {};
    CHECKX(GetThemeFont(htd, hdc, 2 /* TDLG_MAININSTRUCTIONPANE */, 0, TMT_FONT, &lf), S_OK);
    CHECKX(lf.lfHeight, -MulDiv(12, GetDeviceCaps(hdc, LOGPIXELSY), 72));
    CloseThemeData(htd);
    ReleaseDC(hw, hdc);

    /* EnableThemeDialogTexture + dialog WM_ERASEBKGND + WM_CTLCOLORSTATIC */
    struct { DLGTEMPLATE dt; WORD m, c, t; } tpl = {};
    tpl.dt.style = WS_POPUP; tpl.dt.cx = 60; tpl.dt.cy = 60;
    HWND dlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), &tpl.dt, NULL, empty_dlg_proc, 0);
    CHECK(dlg != NULL);
    CHECK(!IsThemeDialogTextureEnabled(dlg));
    HWND ch = CreateWindowA("Static", "s", WS_CHILD | WS_VISIBLE, 3, 5, 20, 20, dlg, (HMENU)100, NULL, NULL);
    CHECK(ch != NULL);
    /* Win11 26100 (own-tests/run5/x{64,86}-7.json.zst): unmanifested (comctl32 v5) Static does NOT enable ETDT_ENABLE on parent. */
    CHECK(!IsThemeDialogTextureEnabled(dlg));
    CHECKX(EnableThemeDialogTexture(dlg, ETDT_ENABLETAB), S_OK);
    CHECK(IsThemeDialogTextureEnabled(dlg));
    HDC chdc = GetDC(ch);
    SendMessageW(dlg, WM_ERASEBKGND, (WPARAM)chdc, 0);
    HBRUSH br = (HBRUSH)SendMessageW(dlg, WM_CTLCOLORSTATIC, (WPARAM)chdc, (LPARAM)ch);
    CHECK(br != NULL && br != GetSysColorBrush(COLOR_BTNFACE));
    POINT org = {};
    CHECK(GetBrushOrgEx(chdc, &org) && org.x == -3 && org.y == -5);
    LOGBRUSH lb = {};
    CHECK(GetObjectA(br, sizeof lb, &lb) == sizeof lb && lb.lbStyle == BS_PATTERN);
    CHECKX(EnableThemeDialogTexture(dlg, ETDT_DISABLE), S_OK);
    CHECK(!IsThemeDialogTextureEnabled(dlg));
    HBRUSH br2 = (HBRUSH)SendMessageW(dlg, WM_CTLCOLORSTATIC, (WPARAM)chdc, (LPARAM)ch);
    CHECK(br2 == GetSysColorBrush(COLOR_BTNFACE));
    ReleaseDC(ch, chdc);
    DestroyWindow(dlg);
    DestroyWindow(hw);

    /* Immersive color ordinals #96 / #100 */
    UINT (WINAPI *pTypeFromName)(LPCWSTR) = (void *)GetProcAddress(ux, MAKEINTRESOURCEA(96));
    const WCHAR **(WINAPI *pNameByIdx)(ULONG_PTR) = (void *)GetProcAddress(ux, MAKEINTRESOURCEA(100));
    CHECK(pTypeFromName && pNameByIdx);
    if (pTypeFromName && pNameByIdx) {
        const WCHAR **nm = pNameByIdx(0);
        CHECK(nm != NULL && *nm != NULL && (*nm)[0] != 0);
        if (nm && *nm) {
            WCHAR full[128];
            swprintf(full, 128, L"Immersive%ls", *nm);
            CHECK(pTypeFromName(full) != ~0u);
        }
        CHECKX(pTypeFromName(L"NoSuchImmersiveColorName"), ~0u);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--ods-child") == 0)
        return run_ods_child();
    test_rev836_ods_not_handled();
    test_rev824_xstate();
    test_rev830_dup_tagged();
    test_rev832_style_and_dialog();
    test_reg_and_regedit();
    test_uxtheme();
    if (fails) {
        fprintf(stderr, "WAVE_845 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_845 OK\n");
    return 0;
}
