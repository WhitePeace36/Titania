/* Wave 631: Real-Game Blockers & Regressions (ARC Raiders + CoD Cold War + AION 2 + Embers) */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { uint64_t CreateTime, ExitTime, KernelTime, UserTime; } KUT_;
typedef struct { uint64_t AccumulatedCycles, CurrentCycleCount; } TCTI_;

/* ---- 1. ARC Raiders: NtQuerySystemInformationEx(SystemCpuSetInformation = 175) ---- */
static void test_cpuset_ex(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *qsi_ex_t)(int, void *, ULONG, void *, ULONG, ULONG *);
    qsi_ex_t pQsiEx = (qsi_ex_t)(void *)GetProcAddress(nt, "NtQuerySystemInformationEx");
    CHECK(pQsiEx != NULL);
    if (!pQsiEx) return;

    BYTE buf[4096];
    ULONG need = 0, got = 0;

    /* Process == NULL with qlen == sizeof(HANDLE) (ARC Raiders startup path) */
    HANDLE proc_null = NULL;
    NTSTATUS_ st = pQsiEx(175, &proc_null, sizeof(proc_null), NULL, 0, &need);
    CHECK(st == (NTSTATUS_)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */);
    CHECK(need >= 32 && (need % 32) == 0 && need <= sizeof(buf));
    if (need > 0 && need <= sizeof(buf)) {
        memset(buf, 0, need);
        st = pQsiEx(175, &proc_null, sizeof(proc_null), buf, need, &got);
        CHECK(st == 0 && got == need);
        DWORD rec_sz = 0, rec_id = 0;
        memcpy(&rec_sz, buf, 4);
        memcpy(&rec_id, buf + 8, 4);
        CHECK(rec_sz == 32 && rec_id >= 0x100);
    }

    /* query == NULL with qlen == 0 -> Win11 26100 rejects NULL/0 input with STATUS_INVALID_PARAMETER */
    got = 0;
    st = pQsiEx(175, NULL, 0, buf, sizeof(buf), &got);
    CHECK(st == (NTSTATUS_)0xC000000D);

    /* Process == current process pseudo-handle (-1) */
    HANDLE proc_self = (HANDLE)(INT_PTR)-1;
    got = 0;
    st = pQsiEx(175, &proc_self, sizeof(proc_self), buf, sizeof(buf), &got);
    CHECK(st == 0 && got == need);

    /* Invalid handle -> STATUS_INVALID_HANDLE (0xC0000008) */
    HANDLE proc_bad = (HANDLE)(INT_PTR)0xDEAD;
    st = pQsiEx(175, &proc_bad, sizeof(proc_bad), buf, sizeof(buf), &got);
    CHECK(st == (NTSTATUS_)0xC0000008);

    /* Bad qlen -> STATUS_INVALID_PARAMETER (0xC000000D) */
    st = pQsiEx(175, &proc_null, 3, buf, sizeof(buf), &got);
    CHECK(st == (NTSTATUS_)0xC000000D);

    /* no query with qlen == sizeof(HANDLE): STATUS_INVALID_PARAMETER as without a length (own-tests realgame_631:67, x64 and
     * x86; q1440.lock.class_175.Ex.query_null.length_8) */
    st = pQsiEx(175, NULL, sizeof(HANDLE), buf, sizeof(buf), &got);
    CHECK(st == (NTSTATUS_)0xC000000D);
}

/* ---- 2. CoD Cold War: TaskDialogIndirect multi-button dialog ---- */
struct td_ctx {
    int mode;
    int got_constructed;
    int got_created;
    int got_destroyed;
    int btn_clicks;
    int vetoed_once;
    int bad_radio_notified;
    int verify_notified;
    int found_safe_mode;
    int found_default_settings;
    int found_ignore;
    int button_count;
    HWND btn_default_hwnd;
    int wrap_static_h;
};

static BOOL CALLBACK td_enum_child(HWND ch, LPARAM lp)
{
    struct td_ctx *ctx = (struct td_ctx *)lp;
    WCHAR cls[64] = { 0 }, txt[128] = { 0 };
    GetClassNameW(ch, cls, 64);
    GetWindowTextW(ch, txt, 128);
    if (lstrcmpiW(cls, L"Button") == 0) {
        ctx->button_count++;
        if (lstrcmpW(txt, L"Safe Mode") == 0) ctx->found_safe_mode = 1;
        if (lstrcmpW(txt, L"Default Settings") == 0) {
            ctx->found_default_settings = 1;
            ctx->btn_default_hwnd = ch;
        }
        if (lstrcmpW(txt, L"Ignore") == 0) ctx->found_ignore = 1;
    } else if (lstrcmpiW(cls, L"Static") == 0 && wcsncmp(txt, L"Error in /", 10) == 0) {
        RECT r = { 0 };
        if (GetClientRect(ch, &r)) ctx->wrap_static_h = r.bottom - r.top;
    }
    return TRUE;
}

static HRESULT CALLBACK td_callback(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LONG_PTR ref)
{
    (void)lp;
    struct td_ctx *ctx = (struct td_ctx *)ref;
    if (msg == TDN_DIALOG_CONSTRUCTED) {
        ctx->got_constructed = 1;
    } else if (msg == TDN_CREATED) {
        ctx->got_created = 1;
        EnumChildWindows(hwnd, td_enum_child, (LPARAM)ctx);
        SendMessageW(hwnd, TDM_SET_ELEMENT_TEXT, TDE_CONTENT, (LPARAM)L"Updated content");
        SendMessageW(hwnd, TDM_ENABLE_BUTTON, 101, FALSE);
        if (ctx->mode == 0) {
            /* First click is vetoed by S_FALSE; second via BM_CLICK closes dialog with 102 */
            SendMessageW(hwnd, TDM_CLICK_BUTTON, 102, 0);
            if (ctx->btn_default_hwnd) SendMessageW(ctx->btn_default_hwnd, BM_CLICK, 0, 0);
        } else if (ctx->mode == 1) {
            SendMessageW(hwnd, TDM_CLICK_RADIO_BUTTON, 201, 0);
            SendMessageW(hwnd, TDM_CLICK_RADIO_BUTTON, 9999, 0); /* invalid radio ID: must be no-op */
            SendMessageW(hwnd, TDM_CLICK_VERIFICATION, FALSE, FALSE);
            SendMessageW(hwnd, TDM_CLICK_BUTTON, 103, 0);
        } else if (ctx->mode == 2) {
            SendMessageW(hwnd, TDM_CLICK_VERIFICATION, TRUE, FALSE); /* no verify checkbox: must be no-op */
            SendMessageW(hwnd, WM_CLOSE, 0, 0);
        } else if (ctx->mode == 3) {
            /* Re-entrancy: TDN_BUTTON_CLICKED(101) clicks 103 inside callback; final button must stay 103 */
            SendMessageW(hwnd, TDM_CLICK_BUTTON, 101, 0);
        } else if (ctx->mode == 4) {
            SendMessageW(hwnd, TDM_CLICK_BUTTON, IDOK, 0);
        }
    } else if (msg == TDN_BUTTON_CLICKED) {
        ctx->btn_clicks++;
        if (ctx->mode == 0 && (int)wp == 102 && !ctx->vetoed_once) {
            ctx->vetoed_once = 1;
            return S_FALSE;
        }
        if (ctx->mode == 3 && (int)wp == 101) {
            SendMessageW(hwnd, TDM_CLICK_BUTTON, 103, 0);
            return S_OK;
        }
    } else if (msg == TDN_RADIO_BUTTON_CLICKED) {
        if ((int)wp == 9999) ctx->bad_radio_notified = 1;
    } else if (msg == TDN_VERIFICATION_CLICKED) {
        ctx->verify_notified++;
    } else if (msg == TDN_DESTROYED) {
        ctx->got_destroyed = 1;
    }
    return S_OK;
}

/* the common controls 6.0 a game's manifest asks for: only they have task dialogs */
static HMODULE load_comctl32_v6(void)
{
    static const char man[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" "
        "publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/></dependentAssembly></dependency></assembly>";
    char path[MAX_PATH + 40];
    DWORD n = GetTempPathA(MAX_PATH, path), wr = 0;
    snprintf(path + n, sizeof path - n, "rg631_%lu.manifest", (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, man, sizeof man - 1, &wr, NULL));
    CloseHandle(f);
    ACTCTXA ac = { sizeof ac };
    ac.lpSource = path;
    HANDLE ctx = CreateActCtxA(&ac);
    ULONG_PTR ck = 0;
    HMODULE cc = NULL;
    CHECK(ctx != INVALID_HANDLE_VALUE && ActivateActCtx(ctx, &ck));
    if (ck) { cc = LoadLibraryA("comctl32.dll"); DeactivateActCtx(0, ck); }
    if (ctx != INVALID_HANDLE_VALUE) ReleaseActCtx(ctx);
    DeleteFileA(path);
    return cc;
}

static void test_task_dialog(void)
{
    /* a program without that manifest gets version 5.82, which has none (own-tests realgame_631:159, x64 and x86) */
    HMODULE old = LoadLibraryA("comctl32.dll");
    CHECK(old != NULL && !GetProcAddress(old, "TaskDialogIndirect") && GetLastError() == ERROR_PROC_NOT_FOUND);
    HMODULE cc = load_comctl32_v6();
    CHECK(cc != NULL);
    if (!cc) return;
    typedef HRESULT (WINAPI *tdi_t)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
    tdi_t pTdi = (tdi_t)(void *)GetProcAddress(cc, "TaskDialogIndirect");
    CHECK(pTdi != NULL);
    if (!pTdi) return;

    /* Invalid cbSize / NULL config -> E_INVALIDARG */
    CHECK(pTdi(NULL, NULL, NULL, NULL) == E_INVALIDARG);
    TASKDIALOGCONFIG bad = { 0 };
    CHECK(pTdi(&bad, NULL, NULL, NULL) == E_INVALIDARG);
    bad.cbSize = sizeof(TASKDIALOGCONFIG) - 1;
    CHECK(pTdi(&bad, NULL, NULL, NULL) == E_INVALIDARG);
    bad.cbSize = sizeof(TASKDIALOGCONFIG) + 1;
    CHECK(pTdi(&bad, NULL, NULL, NULL) == E_INVALIDARG);

    static const TASKDIALOG_BUTTON btns[3] = {
        { 101, L"Safe Mode" },
        { 102, L"Default Settings" },
        { 103, L"Ignore" },
    };
    static const TASKDIALOG_BUTTON radios[2] = {
        { 201, L"Low" },
        { 202, L"Ultra" },
    };

    /* Mode 0: 3 custom buttons, S_FALSE veto then BM_CLICK on button #2 (102), default radio 202, verify checked */
    struct td_ctx ctx0;
    memset(&ctx0, 0, sizeof ctx0);
    ctx0.mode = 0;
    TASKDIALOGCONFIG cfg = { 0 };
    cfg.cbSize = sizeof(cfg);
    cfg.dwFlags = TDF_VERIFICATION_FLAG_CHECKED;
    cfg.pszWindowTitle = L"Call of Duty: Safe Mode";
    cfg.pszMainInstruction = L"Run in Safe Mode?";
    cfg.pszContent = L"Game did not quit properly last time.";
    cfg.cButtons = 3;
    cfg.pButtons = btns;
    cfg.nDefaultButton = 102;
    cfg.cRadioButtons = 2;
    cfg.pRadioButtons = radios;
    cfg.nDefaultRadioButton = 202;
    cfg.pszVerificationText = L"Don't ask again";
    cfg.pfCallback = td_callback;
    cfg.lpCallbackData = (LONG_PTR)&ctx0;

    int pressed = 0, radio = 0;
    BOOL verify = FALSE;
    HRESULT hr = pTdi(&cfg, &pressed, &radio, &verify);
    CHECK(hr == S_OK);
    CHECK(ctx0.got_constructed == 1 && ctx0.got_created == 1 && ctx0.got_destroyed == 1);
    CHECK(ctx0.found_safe_mode == 1 && ctx0.found_default_settings == 1 && ctx0.found_ignore == 1);
    CHECK(ctx0.button_count == 6); /* 3 custom + 2 radios + 1 verify checkbox */
    CHECK(ctx0.vetoed_once == 1 && ctx0.btn_clicks == 2);
    CHECK(pressed == 102 && radio == 202 && verify == TRUE);

    /* Mode 1: TDM_CLICK_RADIO_BUTTON(201), TDM_CLICK_VERIFICATION(FALSE), TDM_CLICK_BUTTON(103) */
    struct td_ctx ctx1;
    memset(&ctx1, 0, sizeof ctx1);
    ctx1.mode = 1;
    cfg.lpCallbackData = (LONG_PTR)&ctx1;
    pressed = 0; radio = 0; verify = TRUE;
    hr = pTdi(&cfg, &pressed, &radio, &verify);
    CHECK(hr == S_OK && pressed == 103 && radio == 201 && verify == FALSE);
    CHECK(ctx1.bad_radio_notified == 0 && ctx1.got_destroyed == 1);

    /* Mode 2: Command links + TDF_ALLOW_DIALOG_CANCELLATION -> WM_CLOSE returns IDCANCEL, no-verify ignores TDM_CLICK_VERIFICATION */
    static const TASKDIALOG_BUTTON cmd_btns[2] = {
        { 301, L"Safe Mode\nRecommended settings" },
        { 302, L"Ignore\nKeep current settings" },
    };
    struct td_ctx ctx2;
    memset(&ctx2, 0, sizeof ctx2);
    ctx2.mode = 2;
    TASKDIALOGCONFIG cfg2 = { 0 };
    cfg2.cbSize = sizeof(cfg2);
    cfg2.dwFlags = TDF_USE_COMMAND_LINKS | TDF_ALLOW_DIALOG_CANCELLATION;
    cfg2.pszWindowTitle = L"Command Links";
    cfg2.cButtons = 2;
    cfg2.pButtons = cmd_btns;
    cfg2.pfCallback = td_callback;
    cfg2.lpCallbackData = (LONG_PTR)&ctx2;
    pressed = 0; verify = FALSE;
    hr = pTdi(&cfg2, &pressed, NULL, &verify);
    CHECK(hr == S_OK && pressed == IDCANCEL && verify == FALSE && ctx2.verify_notified == 0 && ctx2.got_destroyed == 1);

    /* Mode 3: Re-entrant TDM_CLICK_BUTTON(103) inside TDN_BUTTON_CLICKED(101) -> final button must be 103 */
    struct td_ctx ctx3;
    memset(&ctx3, 0, sizeof ctx3);
    ctx3.mode = 3;
    cfg.lpCallbackData = (LONG_PTR)&ctx3;
    pressed = 0;
    hr = pTdi(&cfg, &pressed, NULL, NULL);
    CHECK(hr == S_OK && pressed == 103 && ctx3.got_destroyed == 1);

    /* Mode 4: Overlong unspaced token + trailing line measures with DT_EDITCONTROL so trailing line is not clipped */
    {
        WCHAR content[200];
        wcscpy(content, L"Error in /");
        for (int i = 0; i < 120; i++) content[10 + i] = L'W';
        wcscpy(content + 130, L"\nClick OK.");
        struct td_ctx ctx4;
        memset(&ctx4, 0, sizeof ctx4);
        ctx4.mode = 4;
        TASKDIALOGCONFIG cfg4 = { 0 };
        cfg4.cbSize = sizeof(cfg4);
        cfg4.dwCommonButtons = 1 /* TDCBF_OK_BUTTON */;
        cfg4.pszWindowTitle = L"Wrap Check";
        cfg4.pszContent = content;
        cfg4.pfCallback = td_callback;
        cfg4.lpCallbackData = (LONG_PTR)&ctx4;
        pressed = 0;
        hr = pTdi(&cfg4, &pressed, NULL, NULL);
        /* Without DT_EDITCONTROL in td_layout::measure, content measured 2 lines (~26 px) and clipped "Click OK." */
        CHECK(hr == S_OK && pressed == IDOK && ctx4.wrap_static_h >= 39);
    }
}

/* ---- 3. AION 2: NtQueryInformationThread cls 1, 23, 38 ---- */
static void test_thread_info(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef NTSTATUS_ (WINAPI *qit_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef HRESULT (WINAPI *std_t)(HANDLE, LPCWSTR);
    qit_t pQit = (qit_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    std_t pStd = (std_t)(void *)GetProcAddress(k32, "SetThreadDescription");
    CHECK(pQit != NULL && pStd != NULL);
    if (!pQit || !pStd) return;

    HANDLE cur = GetCurrentThread();
    ULONG ret = 0;

    /* cls=1: ThreadTimes (KERNEL_USER_TIMES, 32 bytes) */
    KUT_ kut;
    memset(&kut, 0, sizeof kut);
    /* a wrong length: ReturnLength untouched on x64, 0 from WOW64 (golden p7.ntinfo.qit.c1/c23.valid_wlen) */
    CHECK(pQit(cur, 1, &kut, 16, &ret) == (NTSTATUS_)0xC0000004 && ret == 0);
    ret = 0;
    CHECK(pQit(cur, 1, &kut, sizeof(kut), &ret) == 0 && ret == 32 && kut.CreateTime != 0);

    /* cls=23: ThreadCycleTime (THREAD_CYCLE_TIME_INFORMATION, 16 bytes) */
    TCTI_ tcti;
    memset(&tcti, 0, sizeof tcti);
    ret = 0;
    CHECK(pQit(cur, 23, &tcti, 8, &ret) == (NTSTATUS_)0xC0000004 && ret == 0);
    ret = 0;
    CHECK(pQit(cur, 23, &tcti, sizeof(tcti), &ret) == 0 && ret == 16 && tcti.AccumulatedCycles > 0);

    /* cls=38: ThreadNameInformation */
    static const WCHAR want_name[] = L"AionWorker631";
    const ULONG want_bytes = (ULONG)(13 * sizeof(WCHAR));
    CHECK(pStd(cur, want_name) == (HRESULT)0x10000000);   /* HRESULT_FROM_NT(STATUS_SUCCESS), Windows 10.0.26100 */

    ULONG need = 0;
    CHECK(pQit(cur, 38, NULL, 0, &need) == (NTSTATUS_)0xC0000023);
    CHECK(need == sizeof(USTR_) + want_bytes);

    BYTE nbuf[256];
    memset(nbuf, 0xCC, sizeof nbuf);
    ULONG need2 = 0;
    CHECK(pQit(cur, 38, nbuf, need - 2, &need2) == (NTSTATUS_)0xC0000023 && need2 == need);

    ret = 0;
    CHECK(pQit(cur, 38, nbuf, sizeof(nbuf), &ret) == 0 && ret == need);
    USTR_ *us = (USTR_ *)nbuf;
    CHECK(us->Length == want_bytes && us->MaximumLength == want_bytes);
    CHECK(us->Buffer == (WCHAR *)(nbuf + sizeof(USTR_)));
    CHECK(memcmp(us->Buffer, want_name, want_bytes) == 0);
#ifdef __x86_64__
    /* Verify x64 UNICODE_STRING padding bytes (4..7) are zeroed, not leaked stack */
    CHECK(nbuf[4] == 0 && nbuf[5] == 0 && nbuf[6] == 0 && nbuf[7] == 0);
#endif

    /* Clear thread description -> empty UNICODE_STRING */
    CHECK(pStd(cur, NULL) == (HRESULT)0x10000000);
    ret = 0;
    CHECK(pQit(cur, 38, nbuf, sizeof(USTR_), &ret) == 0 && ret == sizeof(USTR_));
    CHECK(us->Length == 0 && us->MaximumLength == 0 && us->Buffer == (WCHAR *)(nbuf + sizeof(USTR_)));

    /* Access rights: SYNCHRONIZE denied, THREAD_QUERY_LIMITED_INFORMATION allowed */
    HANDLE h_sync = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
    HANDLE h_qlim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(h_sync != NULL && h_qlim != NULL);
    if (h_sync) {
        CHECK(pQit(h_sync, 1, &kut, sizeof(kut), NULL) == (NTSTATUS_)0xC0000022);
        CHECK(pQit(h_sync, 23, &tcti, sizeof(tcti), NULL) == (NTSTATUS_)0xC0000022);
        CHECK(pQit(h_sync, 38, nbuf, sizeof(nbuf), NULL) == (NTSTATUS_)0xC0000022);
        CloseHandle(h_sync);
    }
    if (h_qlim) {
        CHECK(pQit(h_qlim, 1, &kut, sizeof(kut), NULL) == 0);
        CHECK(pQit(h_qlim, 23, &tcti, sizeof(tcti), NULL) == 0);
        CHECK(pQit(h_qlim, 38, nbuf, sizeof(nbuf), NULL) == 0);
        CloseHandle(h_qlim);
    }
}

/* ---- 4. Embers: uxtheme ordinals #133 & #135 ---- */
static void test_uxtheme_darkmode(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL);
    if (!ux) return;

    typedef BOOL (WINAPI *admw_t)(HWND, BOOL);
    typedef int (WINAPI *spam_t)(int);
    void *o133 = (void *)GetProcAddress(ux, (LPCSTR)133);
    void *o135 = (void *)GetProcAddress(ux, (LPCSTR)135);
    CHECK(o133 != NULL && o135 != NULL && o133 != o135);
    /* Windows 11 10.0.26100 exports them without a name ("uxtheme.dll 133 - -", "uxtheme.dll 135 - -" in
     * tests/win_oracle/q1440 q1440_exports_x64.tsv and _x86.tsv) */
    SetLastError(0);
    CHECK(GetProcAddress(ux, "AllowDarkModeForWindow") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
    SetLastError(0);
    CHECK(GetProcAddress(ux, "SetPreferredAppMode") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);

    if (o133) {
        admw_t pAdmw = (admw_t)o133;
        CHECK(pAdmw(NULL, TRUE) == FALSE);
        HWND w = CreateWindowExW(0, L"STATIC", L"dark631", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(w != NULL);
        if (w) {
            CHECK(pAdmw(w, TRUE) == FALSE);
            CHECK(pAdmw(w, FALSE) == TRUE);
            DestroyWindow(w);
        }
    }
    if (o135) {
        spam_t pSpam = (spam_t)o135;
        int prev0 = pSpam(1 /* AllowDark */);
        int prev1 = pSpam(2 /* ForceDark */);
        int prev2 = pSpam(prev0);
        CHECK(prev0 == 0 && prev1 == 1 && prev2 == 2);
    }
}

int main(void)
{
    test_cpuset_ex();
    test_task_dialog();
    test_thread_info();
    test_uxtheme_darkmode();
    if (fails) {
        printf("REALGAME_631 FAIL (%d)\n", fails);
        return 1;
    }
    printf("REALGAME_631 OK\n");
    return 0;
}
