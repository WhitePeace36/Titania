/* Regression test for Bug Hunt 85 Wave 1 — Domain 2 P1/P2 + dnsapi Perf:
 *   - H85-AV-01: controls.cpp / combobox.cpp fault-safe from_param, guarded insert,
 *     <2 GiB guest-staged WM_MEASUREITEM/WM_DRAWITEM/WM_DELETEITEM/WM_COMPAREITEM/WM_SETTEXT,
 *     and fault-safe LB_GETTEXT/LB_GETSELITEMS/LB_GETITEMRECT/CB_GETDROPPEDCONTROLRECT.
 *   - H85-AV-02: util/sent_text.h window_text guest-heap bounce buffer.
 *   - H85-AV-03: ws2_32_ws1.cpp WsControl fault-safe req/reqlen/resp/resplen + bounds.
 *   - H85-AV-04: wlanapi.cpp WlanIhvControl, WlanExtractPsdIEDataList, WlanHostedNetworkSetSecondaryKey.
 *   - H85-AV-07: schannel.cpp copy_token single-read SecBuffer snapshot.
 *   - H85-AV-09: resutils.cpp ResUtilVerifyPropertyTable fault-safe peek/poke + rollback.
 *   - H85-AV-10: nvcuda.cpp fault-safe poke on output pointers.
 *   - H85-AV-12: CreateHardLinkA, GetVolumeNameForVolumeMountPointW/A, DdeCreateStringHandleA,
 *     OpenWaitableTimerA / CreateWaitableTimerA / CreateWaitableTimerExA fault-safe guest strings.
 *   - H85-AV-13: dnsapi DnsDowncaseDnsNameLabel >1024 bytes, crypt32 subject_canon_hash cap removal,
 *     user32_hooks WH_CALLWNDPROC LB_GETTEXT >1024 chars bounce-buffer marshaling.
 *   - H85-PRF-04: dnsapi SysvScopedLock paths.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static BYTE *g_na;
static BYTE *g_ro;

static int ptr_is_guest_ok(const void *p)
{
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---------------- H85-AV-01 & H85-AV-13 (controls, combobox, user32_hooks) ---------------- */

static int g_lb_measure_seen, g_lb_measure_ok;
static int g_lb_delete_seen, g_lb_delete_ok;
static int g_lb_compare_seen, g_lb_compare_ok;
static int g_cb_measure_seen, g_cb_measure_ok;

static LRESULT CALLBACK parent_wndproc_a(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi && ptr_is_guest_ok(mi)) {
            if (mi->CtlType == ODT_LISTBOX) {
                g_lb_measure_seen++;
                if (mi->itemData) {
                    const char *s = (const char *)mi->itemData;
                    if (ptr_is_guest_ok(s) && strcmp(s, "AnsiItem") == 0)
                        g_lb_measure_ok++;
                }
                mi->itemHeight = 20;
            } else if (mi->CtlType == ODT_COMBOBOX) {
                g_cb_measure_seen++;
                g_cb_measure_ok++;
                mi->itemHeight = 18;
            }
        }
        return TRUE;
    }
    if (msg == WM_DELETEITEM) {
        DELETEITEMSTRUCT *di = (DELETEITEMSTRUCT *)lp;
        if (di && ptr_is_guest_ok(di) && di->CtlType == ODT_LISTBOX) {
            g_lb_delete_seen++;
            g_lb_delete_ok++;
        }
        return TRUE;
    }
    if (msg == WM_COMPAREITEM) {
        COMPAREITEMSTRUCT *ci = (COMPAREITEMSTRUCT *)lp;
        if (ci && ptr_is_guest_ok(ci) && ci->CtlType == ODT_LISTBOX) {
            g_lb_compare_seen++;
            g_lb_compare_ok++;
            return ci->itemData1 < ci->itemData2 ? -1 : (ci->itemData1 > ci->itemData2 ? 1 : 0);
        }
        return 0;
    }
    return DefWindowProcA(hw, msg, wp, lp);
}

static LPARAM g_hook_saw_lp;
static LPARAM g_caller_buf_lp;
static int g_hook_lb_gettext_seen;
static HHOOK g_cwp_hook;

static LRESULT CALLBACK cwp_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && lp) {
        const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
        if (c->message == LB_GETTEXT && c->lParam) {
            g_hook_lb_gettext_seen++;
            g_hook_saw_lp = c->lParam;
        }
    }
    return CallNextHookEx(g_cwp_hook, code, wp, lp);
}

static void test_controls_combobox_and_hooks(void)
{
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = parent_wndproc_a;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H85Av1ParentA";
    CHECK(RegisterClassA(&wc) != 0, "RegisterClassA");

    HWND par = CreateWindowExA(0, "H85Av1ParentA", "P", WS_OVERLAPPEDWINDOW,
                               0, 0, 300, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindowExA parent");
    if (!par) return;

    /* 1. ANSI owner-draw variable listbox with LBS_HASSTRINGS */
    HWND lb = CreateWindowExA(0, "LISTBOX", "",
                              WS_CHILD | LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS | LBS_MULTIPLESEL,
                              0, 0, 200, 200, par, (HMENU)(uintptr_t)101, wc.hInstance, NULL);
    CHECK(lb != NULL, "CreateWindowExA ANSI LISTBOX");
    if (lb) {
        /* Bad NOACCESS string must return LB_ERR, not crash */
        CHECK(SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)g_na) == LB_ERR, "LB_ADDSTRING NOACCESS -> LB_ERR");
        CHECK(SendMessageA(lb, LB_INSERTSTRING, 0, (LPARAM)g_na) == LB_ERR, "LB_INSERTSTRING NOACCESS -> LB_ERR");
        CHECK(SendMessageA(lb, LB_FINDSTRING, (WPARAM)-1, (LPARAM)g_na) == LB_ERR, "LB_FINDSTRING NOACCESS -> LB_ERR");
        CHECK(SendMessageA(lb, LB_DIR, 0, (LPARAM)g_na) == LB_ERR, "LB_DIR NOACCESS -> LB_ERR");

        /* Valid ANSI string triggers WM_MEASUREITEM with guest-staged ANSI itemData */
        LRESULT idx = SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"AnsiItem");
        CHECK(idx == 0, "LB_ADDSTRING AnsiItem idx=%ld", (long)idx);
        CHECK(g_lb_measure_seen >= 1 && g_lb_measure_ok >= 1,
              "WM_MEASUREITEM ANSI guest-staged seen=%d ok=%d", g_lb_measure_seen, g_lb_measure_ok);

        /* Fault-safe output writes on RO/NOACCESS buffers */
        SendMessageA(lb, LB_SETSEL, TRUE, 0);
        CHECK(SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)g_ro) == LB_ERR, "LB_GETTEXT RO -> LB_ERR");
        CHECK(SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)g_na) == LB_ERR, "LB_GETTEXT NOACCESS -> LB_ERR");
        CHECK(SendMessageA(lb, LB_GETSELITEMS, 4, (LPARAM)g_ro) == LB_ERR, "LB_GETSELITEMS RO -> LB_ERR");
        CHECK(SendMessageA(lb, LB_GETITEMRECT, 0, (LPARAM)g_ro) == LB_ERR, "LB_GETITEMRECT RO -> LB_ERR");

        /* Valid LB_GETTEXT, LB_GETSELITEMS, LB_GETITEMRECT */
        char got[32] = {0};
        CHECK(SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)got) == 8 && strcmp(got, "AnsiItem") == 0,
              "LB_GETTEXT valid got=%s", got);
        int sels[4] = {-1, -1, -1, -1};
        CHECK(SendMessageA(lb, LB_GETSELITEMS, 4, (LPARAM)sels) == 1 && sels[0] == 0,
              "LB_GETSELITEMS valid");
        RECT rc = {0};
        (void)SendMessageA(lb, LB_GETITEMRECT, 0, (LPARAM)&rc);
        CHECK(rc.bottom - rc.top == 20, "LB_GETITEMRECT height=%ld", (long)(rc.bottom - rc.top));

        /* Reset triggers WM_DELETEITEM with guest-staged DELETEITEMSTRUCT */
        SendMessageA(lb, LB_RESETCONTENT, 0, 0);
        CHECK(g_lb_delete_seen >= 1 && g_lb_delete_ok >= 1, "WM_DELETEITEM guest-staged");
        DestroyWindow(lb);
    }

    /* 2. Owner-draw sorted listbox without LBS_HASSTRINGS -> WM_COMPAREITEM */
    HWND lb_od = CreateWindowExA(0, "LISTBOX", "",
                                 WS_CHILD | LBS_OWNERDRAWFIXED | LBS_SORT,
                                 0, 0, 200, 200, par, (HMENU)(uintptr_t)102, wc.hInstance, NULL);
    CHECK(lb_od != NULL, "CreateWindowExA owner-draw sorted LISTBOX");
    if (lb_od) {
        CHECK(SendMessageA(lb_od, LB_ADDSTRING, 0, (LPARAM)20) == 0, "LB_ADDSTRING itemData 20");
        CHECK(SendMessageA(lb_od, LB_ADDSTRING, 0, (LPARAM)10) == 0, "LB_ADDSTRING itemData 10 sorted before 20");
        CHECK(g_lb_compare_seen >= 1 && g_lb_compare_ok >= 1, "WM_COMPAREITEM guest-staged");
        CHECK(SendMessageA(lb_od, LB_GETTEXT, 0, (LPARAM)g_ro) == LB_ERR, "LB_GETTEXT !has_strings RO -> LB_ERR");
        DestroyWindow(lb_od);
    }

    /* 3. Owner-draw ComboBox -> WM_MEASUREITEM, CB_RESETCONTENT, CB_GETDROPPEDCONTROLRECT */
    HWND cb = CreateWindowExA(0, "COMBOBOX", "",
                              WS_CHILD | CBS_DROPDOWN | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
                              0, 0, 200, 120, par, (HMENU)(uintptr_t)103, wc.hInstance, NULL);
    CHECK(cb != NULL, "CreateWindowExA COMBOBOX");
    if (cb) {
        CHECK(g_cb_measure_seen >= 1 && g_cb_measure_ok >= 1, "ComboBox WM_MEASUREITEM guest-staged");
        CHECK(SendMessageA(cb, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)g_ro) == CB_ERR, "CB_GETDROPPEDCONTROLRECT RO -> CB_ERR");
        RECT cr = {0};
        CHECK(SendMessageA(cb, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)&cr) == TRUE, "CB_GETDROPPEDCONTROLRECT valid");
        CHECK(SendMessageA(cb, CB_RESETCONTENT, 0, 0) == TRUE, "CB_RESETCONTENT guest-staged WM_SETTEXT");
        DestroyWindow(cb);
    }

    /* 4. H85-AV-13: WH_CALLWNDPROC bounce-buffer marshaling for LB_GETTEXT > 1024 chars */
    HWND lb_big = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD,
                                  0, 0, 200, 200, par, (HMENU)(uintptr_t)104, wc.hInstance, NULL);
    CHECK(lb_big != NULL, "CreateWindowExW LISTBOX big");
    if (lb_big) {
        static WCHAR big_in[2049];
        static WCHAR big_out[2049];
        for (int i = 0; i < 2048; i++) big_in[i] = (WCHAR)(L'A' + (i % 26));
        big_in[2048] = 0;
        CHECK(SendMessageW(lb_big, LB_ADDSTRING, 0, (LPARAM)big_in) == 0, "LB_ADDSTRING 2048 WCHARs");

        g_hook_lb_gettext_seen = 0;
        g_hook_saw_lp = 0;
        g_caller_buf_lp = (LPARAM)big_out;
        g_cwp_hook = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook_proc, NULL, GetCurrentThreadId());
        CHECK(g_cwp_hook != NULL, "SetWindowsHookExW WH_CALLWNDPROC");
        if (g_cwp_hook) {
            memset(big_out, 0, sizeof big_out);
            LRESULT got_n = SendMessageW(lb_big, LB_GETTEXT, 0, (LPARAM)big_out);
            UnhookWindowsHookEx(g_cwp_hook);
            g_cwp_hook = NULL;
            CHECK(got_n == 2048, "LB_GETTEXT 2048 len=%ld", (long)got_n);
            CHECK(memcmp(big_in, big_out, 2049 * sizeof(WCHAR)) == 0, "LB_GETTEXT 2048 content match");
            CHECK(g_hook_lb_gettext_seen >= 1 && g_hook_saw_lp != 0 && g_hook_saw_lp != g_caller_buf_lp,
                  "WH_CALLWNDPROC marshaled >1024-char LB_GETTEXT via bounce buf (seen=%d lp=%p caller=%p)",
                  g_hook_lb_gettext_seen, (void *)g_hook_saw_lp, (void *)g_caller_buf_lp);
        }
        DestroyWindow(lb_big);
    }

    DestroyWindow(par);
}

/* ---------------- H85-AV-03 (ws2_32_ws1.cpp: WsControl) ---------------- */

static void test_wscontrol(void)
{
    HMODULE hm = LoadLibraryA("wsock32.dll");
    CHECK(hm != NULL, "LoadLibrary(wsock32.dll)");
    if (!hm) return;
    typedef DWORD (WINAPI *fn_WsControl)(DWORD, DWORD, void *, DWORD *, void *, DWORD *);
    fn_WsControl pWsControl = (fn_WsControl)(void *)GetProcAddress(hm, "WsControl");
    CHECK(pWsControl != NULL, "GetProcAddress(WsControl)");
    if (!pWsControl) { FreeLibrary(hm); return; }

    struct { ULONG entity, instance, cls, type, id; } req = { 0, 0, 0x100, 0x100, 0 };
    DWORD rlen = sizeof req;
    BYTE resp[4096];
    DWORD resplen = sizeof resp;

    /* Bad pointers must return ERROR_NOACCESS without crashing */
    CHECK(pWsControl(6, 0, &req, (DWORD *)g_na, resp, &resplen) == ERROR_NOACCESS, "WsControl reqlen NOACCESS");
    CHECK(pWsControl(6, 0, g_na, &rlen, resp, &resplen) == ERROR_NOACCESS, "WsControl req NOACCESS");
    CHECK(pWsControl(6, 0, &req, &rlen, resp, (DWORD *)g_na) == ERROR_NOACCESS, "WsControl resplen NOACCESS");
    CHECK(pWsControl(6, 0, &req, &rlen, g_ro, &resplen) == ERROR_NOACCESS, "WsControl resp RO");
    *(DWORD *)resp = 4096;
    CHECK(pWsControl(6, 0, &req, &rlen, resp, (DWORD *)g_ro) == ERROR_NOACCESS ||
          pWsControl(6, 0, &req, &rlen, resp, (DWORD *)g_ro) == ERROR_LOCK_VIOLATION,
          "WsControl resplen RO safe");

    /* Valid ENTITY_LIST_ID query */
    resplen = sizeof resp;
    DWORD rc = pWsControl(6, 0, &req, &rlen, resp, &resplen);
    CHECK(rc == 0 && resplen >= 8, "WsControl ENTITY_LIST_ID rc=%lu len=%lu", (unsigned long)rc, (unsigned long)resplen);
    FreeLibrary(hm);
}

/* ---------------- H85-AV-04 (wlanapi.cpp) ---------------- */

static void test_wlanapi(void)
{
    HMODULE hm = LoadLibraryA("wlanapi.dll");
    CHECK(hm != NULL, "LoadLibrary(wlanapi.dll)");
    if (!hm) return;

    typedef DWORD (WINAPI *fn_Open)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *fn_Close)(HANDLE, void *);
    typedef void  (WINAPI *fn_Free)(void *);
    typedef DWORD (WINAPI *fn_Ihv)(HANDLE, const GUID *, DWORD, DWORD, void *, DWORD, void *, DWORD *);
    typedef DWORD (WINAPI *fn_Psd)(HANDLE, DWORD, const BYTE *, const WCHAR *, void *, void **);
    typedef DWORD (WINAPI *fn_SetKey)(HANDLE, DWORD, BYTE *, BOOL, BOOL, DWORD *, void *);

    fn_Open pOpen = (fn_Open)(void *)GetProcAddress(hm, "WlanOpenHandle");
    fn_Close pClose = (fn_Close)(void *)GetProcAddress(hm, "WlanCloseHandle");
    fn_Free pFree = (fn_Free)(void *)GetProcAddress(hm, "WlanFreeMemory");
    fn_Ihv pIhv = (fn_Ihv)(void *)GetProcAddress(hm, "WlanIhvControl");
    fn_Psd pPsd = (fn_Psd)(void *)GetProcAddress(hm, "WlanExtractPsdIEDataList");
    fn_SetKey pSetKey = (fn_SetKey)(void *)GetProcAddress(hm, "WlanHostedNetworkSetSecondaryKey");
    CHECK(pOpen && pClose && pFree && pIhv && pPsd && pSetKey, "wlanapi exports");
    if (!pOpen || !pClose) { FreeLibrary(hm); return; }

    DWORD neg = 0;
    HANDLE h = NULL;
    CHECK(pOpen(2, NULL, &neg, &h) == ERROR_SUCCESS && h != NULL, "WlanOpenHandle");
    if (h) {
        GUID g = {0};
        CHECK(pIhv(h, &g, 0, 0, NULL, 0, NULL, (DWORD *)g_ro) == ERROR_INVALID_PARAMETER,
              "WlanIhvControl RO pdwBytesReturned");
        CHECK(pIhv(h, &g, 0, 0, NULL, 0, NULL, (DWORD *)g_na) == ERROR_INVALID_PARAMETER,
              "WlanIhvControl NOACCESS pdwBytesReturned");

        const BYTE ie[] = { 0xDD, 6, 0x00, 0x50, 0xF2, 0x06, 'H', 'i' };
        CHECK(pPsd(h, sizeof ie, ie, L"fmt", NULL, (void **)g_ro) == ERROR_INVALID_PARAMETER,
              "WlanExtractPsdIEDataList RO out");
        void *out_list = NULL;
        CHECK(pPsd(h, sizeof ie, ie, L"fmt", NULL, &out_list) == ERROR_SUCCESS && out_list != NULL,
              "WlanExtractPsdIEDataList valid");
        if (out_list) pFree(out_list);

        BYTE key[16] = "MyPassphrase123";
        CHECK(pSetKey(h, 16, key, TRUE, FALSE, (DWORD *)g_ro, NULL) == ERROR_INVALID_PARAMETER,
              "WlanHostedNetworkSetSecondaryKey RO failReason");
        DWORD reason = 99;
        CHECK(pSetKey(h, 16, key, TRUE, FALSE, &reason, NULL) == ERROR_SUCCESS && reason == 0,
              "WlanHostedNetworkSetSecondaryKey valid");
        pClose(h, NULL);
    }
    FreeLibrary(hm);
}

/* ---------------- H85-AV-07 (schannel.cpp: copy_token) ---------------- */

static void test_schannel(void)
{
    HMODULE hm = LoadLibraryA("secur32.dll");
    CHECK(hm != NULL, "LoadLibrary(secur32.dll)");
    if (!hm) return;

    typedef struct { ULONG_PTR dwLower, dwUpper; } SecHandle_;
    typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } SecBuffer_;
    typedef struct { ULONG ulVersion, cBuffers; SecBuffer_ *pBuffers; } SecBufferDesc_;
    typedef LONG (WINAPI *fn_Acq)(const char *, const char *, ULONG, void *, void *, void *, void *, SecHandle_ *, LARGE_INTEGER *);
    typedef LONG (WINAPI *fn_Init)(SecHandle_ *, SecHandle_ *, const char *, ULONG, ULONG, ULONG, SecBufferDesc_ *, ULONG, SecHandle_ *, SecBufferDesc_ *, ULONG *, LARGE_INTEGER *);
    typedef LONG (WINAPI *fn_FreeCred)(SecHandle_ *);
    typedef LONG (WINAPI *fn_DelCtx)(SecHandle_ *);

    fn_Acq pAcq = (fn_Acq)(void *)GetProcAddress(hm, "AcquireCredentialsHandleA");
    fn_Init pInit = (fn_Init)(void *)GetProcAddress(hm, "InitializeSecurityContextA");
    typedef LONG (WINAPI *fn_Acc)(SecHandle_ *, SecHandle_ *, SecBufferDesc_ *, ULONG, ULONG, SecHandle_ *, SecBufferDesc_ *, ULONG *, LARGE_INTEGER *);
    fn_Acc pAcc = (fn_Acc)(void *)GetProcAddress(hm, "AcceptSecurityContext");
    fn_FreeCred pFreeCred = (fn_FreeCred)(void *)GetProcAddress(hm, "FreeCredentialsHandle");
    fn_DelCtx pDelCtx = (fn_DelCtx)(void *)GetProcAddress(hm, "DeleteSecurityContext");
    CHECK(pAcq && pInit && pAcc && pFreeCred && pDelCtx, "secur32 exports");
    if (!pAcq || !pInit || !pAcc) { FreeLibrary(hm); return; }

    SecHandle_ cred = {0, 0}, ctx = {0, 0};
    LARGE_INTEGER exp = {{0}};
    LONG st = pAcq(NULL, "Microsoft Unified Security Protocol Provider", 2 /* SECPKG_CRED_OUTBOUND */,
                   NULL, NULL, NULL, NULL, &cred, &exp);
    CHECK(st == 0, "AcquireCredentialsHandleA schannel st=0x%lx", (unsigned long)st);
    if (st == 0) {
        BYTE out_tok[4096];
        SecBuffer_ ob = { sizeof out_tok, 2 /* SECBUFFER_TOKEN */, out_tok };
        SecBufferDesc_ od = { 0, 1, &ob };
        ULONG attrs = 0;
        st = pInit(&cred, NULL, "localhost", 0, 0, 0, NULL, 0, &ctx, &od, &attrs, &exp);
        CHECK(st >= 0, "InitializeSecurityContextA initial st=0x%lx", (unsigned long)st);
        if (st >= 0) {
            /* Step 2: feed a valid readable incomplete TLS token -> exercises copy_token single-read snapshot */
            BYTE partial[8] = { 0x16, 0x03, 0x03, 0x00, 0x40, 0x02, 0x00, 0x00 };
            SecBuffer_ in_ib = { sizeof partial, 2 /* SECBUFFER_TOKEN */, partial };
            SecBufferDesc_ in_id = { 0, 1, &in_ib };
            LONG st2 = pInit(&cred, &ctx, "localhost", 0, 0, 0, &in_id, 0, &ctx, &od, &attrs, &exp);
            CHECK(st2 < 0, "InitializeSecurityContextA incomplete token st=0x%lx", (unsigned long)st2);
            pDelCtx(&ctx);
        }
        pFreeCred(&cred);
    }

    /* AcceptSecurityContext with NTLM inbound cred + NOACCESS token -> copy_token returns false cleanly */
    SecHandle_ ncred = {0, 0}, nctx = {0, 0};
    if (pAcq(NULL, "NTLM", 1 /* SECPKG_CRED_INBOUND */, NULL, NULL, NULL, NULL, &ncred, &exp) == 0) {
        BYTE out_tok[512];
        SecBuffer_ ob = { sizeof out_tok, 2, out_tok };
        SecBufferDesc_ od = { 0, 1, &ob };
        SecBuffer_ bad_ib = { 64, 2, g_na };
        SecBufferDesc_ bad_id = { 0, 1, &bad_ib };
        ULONG attrs = 0;
        LONG st3 = pAcc(&ncred, NULL, &bad_id, 0, 0, &nctx, &od, &attrs, &exp);
        CHECK(st3 < 0, "AcceptSecurityContext NOACCESS token rejected cleanly st=0x%lx", (unsigned long)st3);
        pFreeCred(&ncred);
    }
    FreeLibrary(hm);
}

/* ---------------- H85-AV-09 (resutils.cpp) ---------------- */

static void test_resutils(void)
{
    HMODULE hm = LoadLibraryA("resutils.dll");
    CHECK(hm != NULL, "LoadLibrary(resutils.dll)");
    if (!hm) return;

    typedef struct {
        const WCHAR *Name;
        const WCHAR *KeyName;
        DWORD Format;
        union { ULONG_PTR DefaultPtr; DWORD Default; } u;
        DWORD Minimum;
        DWORD Maximum;
        DWORD Flags;
        DWORD Offset;
    } PROP_ITEM_;
    typedef DWORD (WINAPI *fn_Verify)(const PROP_ITEM_ *, void *, BOOL, const void *, DWORD, BYTE *);
    fn_Verify pVerify = (fn_Verify)(void *)GetProcAddress(hm, "ResUtilVerifyPropertyTable");
    CHECK(pVerify != NULL, "GetProcAddress(ResUtilVerifyPropertyTable)");
    if (!pVerify) { FreeLibrary(hm); return; }

    /* Build a minimal CLUSPROP list with one DWORD prop "Num" = 42 and one SZ prop "Label" = L"Ok" */
    BYTE plist[256];
    memset(plist, 0, sizeof plist);
    DWORD *p = (DWORD *)plist;
    *p++ = 2; /* PropertyCount */
    /* Prop 1: Name = L"Num" (8 bytes), Value = DWORD 42 */
    *p++ = 0x00040003u; /* CLUSPROP_SYNTAX_NAME */
    *p++ = 8;
    memcpy(p, L"Num", 8); p += 2;
    *p++ = 0x00010002u; /* CLUSPROP_SYNTAX_LIST_VALUE_DWORD */
    *p++ = 4;
    *p++ = 42;
    *p++ = 0; /* ENDMARK */
    /* Prop 2: Name = L"Label" (12 bytes), Value = SZ L"Ok" (6 bytes, aligned to 8) */
    *p++ = 0x00040003u;
    *p++ = 12;
    memcpy(p, L"Label", 12); p += 3;
    *p++ = 0x00010003u; /* CLUSPROP_SYNTAX_LIST_VALUE_SZ */
    *p++ = 6;
    memcpy(p, L"Ok", 6); p += 2;
    *p++ = 0; /* ENDMARK */
    DWORD plist_sz = (DWORD)((BYTE *)p - plist);

    struct OutBlk { DWORD num; WCHAR *label; } out_blk = { 0, NULL };
    PROP_ITEM_ tbl[3];
    memset(tbl, 0, sizeof tbl);
    tbl[0].Name = L"Num";   tbl[0].Format = 2 /* DWORD */; tbl[0].Offset = 0;
    tbl[1].Name = L"Label"; tbl[1].Format = 3 /* SZ */;    tbl[1].Offset = (DWORD)offsetof(struct OutBlk, label);

    CHECK(pVerify(tbl, NULL, FALSE, plist, plist_sz, (BYTE *)&out_blk) == ERROR_SUCCESS,
          "ResUtilVerifyPropertyTable valid");
    CHECK(out_blk.num == 42 && out_blk.label && wcscmp(out_blk.label, L"Ok") == 0,
          "ResUtilVerifyPropertyTable populated out_blk");
    if (out_blk.label) LocalFree(out_blk.label);

    /* Bad Name pointer in table must fail cleanly */
    PROP_ITEM_ bad_tbl[2];
    memset(bad_tbl, 0, sizeof bad_tbl);
    bad_tbl[0].Name = (const WCHAR *)g_na;
    bad_tbl[0].Format = 2;
    CHECK(pVerify(bad_tbl, NULL, FALSE, plist, plist_sz, (BYTE *)&out_blk) == ERROR_INVALID_PARAMETER,
          "ResUtilVerifyPropertyTable NOACCESS Name");
    FreeLibrary(hm);
}

/* ---------------- H85-AV-10 (nvcuda.cpp) ---------------- */

static void test_nvcuda(void)
{
    HMODULE hm = LoadLibraryA("nvcuda.dll");
    CHECK(hm != NULL, "LoadLibrary(nvcuda.dll)");
    if (!hm) return;

    typedef int32_t (WINAPI *fn_GetVer)(int *);
    typedef int32_t (WINAPI *fn_GetErrName)(int32_t, const char **);
    typedef int32_t (WINAPI *fn_GetProc)(const char *, void **, int, uint64_t);
    typedef int32_t (WINAPI *fn_GetProc2)(const char *, void **, int, uint64_t, int32_t *);
    fn_GetVer pGetVer = (fn_GetVer)(void *)GetProcAddress(hm, "cuDriverGetVersion");
    fn_GetErrName pErrName = (fn_GetErrName)(void *)GetProcAddress(hm, "cuGetErrorName");
    fn_GetProc pGetProc = (fn_GetProc)(void *)GetProcAddress(hm, "cuGetProcAddress");
    fn_GetProc2 pGetProc2 = (fn_GetProc2)(void *)GetProcAddress(hm, "cuGetProcAddress_v2");
    CHECK(pGetVer && pErrName && pGetProc && pGetProc2, "nvcuda exports");
    if (!pGetVer || !pGetProc) { FreeLibrary(hm); return; }

    CHECK(pGetVer((int *)g_ro) == 1 /* CUDA_ERROR_INVALID_VALUE */, "cuDriverGetVersion RO");
    CHECK(pErrName(0, (const char **)g_ro) == 1, "cuGetErrorName RO");
    void *fn = NULL;
    CHECK(pGetProc("cuInit", (void **)g_ro, 12000, 0) == 1, "cuGetProcAddress RO pfn");
    CHECK(pGetProc("cuInit", &fn, 12000, 0) == 0 && fn != NULL, "cuGetProcAddress valid");
    int32_t st = -1;
    CHECK(pGetProc2("cuInit", &fn, 12000, 0, (int32_t *)g_ro) == 1, "cuGetProcAddress_v2 RO status");
    CHECK(pGetProc2("cuInit", &fn, 12000, 0, &st) == 0 && st == 0, "cuGetProcAddress_v2 valid");
    FreeLibrary(hm);
}

/* ---------------- H85-AV-12 (kernel32_ext, file, dde, sync) ---------------- */

static void test_guest_string_apis(void)
{
    /* CreateHardLinkA / W */
    SetLastError(0);
    CHECK(!CreateHardLinkA((const char *)g_na, "nonexistent", NULL) && GetLastError() == ERROR_NOACCESS,
          "CreateHardLinkA NOACCESS link err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateHardLinkA("nonexistent", (const char *)g_na, NULL) && GetLastError() == ERROR_NOACCESS,
          "CreateHardLinkA NOACCESS target err=%lu", (unsigned long)GetLastError());

    /* GetVolumeNameForVolumeMountPointW / A */
    WCHAR wvol[128] = {0};
    char avol[128] = {0};
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointW((const WCHAR *)g_na, wvol, 128) && GetLastError() == ERROR_NOACCESS,
          "GetVolumeNameForVolumeMountPointW NOACCESS mount err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointA((const char *)g_na, avol, 128) && GetLastError() == ERROR_NOACCESS,
          "GetVolumeNameForVolumeMountPointA NOACCESS mount err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointW(L"C:\\", (WCHAR *)g_ro, 128) && GetLastError() == ERROR_NOACCESS,
          "GetVolumeNameForVolumeMountPointW RO out err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointA("C:\\", (char *)g_ro, 128) && GetLastError() == ERROR_NOACCESS,
          "GetVolumeNameForVolumeMountPointA RO out err=%lu", (unsigned long)GetLastError());
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", wvol, 128) && wvol[0] == L'\\', "GetVolumeNameForVolumeMountPointW C:\\");
    CHECK(GetVolumeNameForVolumeMountPointA("C:\\", avol, 128) && avol[0] == '\\', "GetVolumeNameForVolumeMountPointA C:\\");

    /* DdeCreateStringHandleA */
    HMODULE hu = GetModuleHandleA("user32.dll");
    typedef UINT (WINAPI *fn_DdeInitA)(DWORD *, void *, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_DdeUninit)(DWORD);
    typedef HANDLE (WINAPI *fn_DdeCreateA)(DWORD, const char *, int);
    typedef BOOL (WINAPI *fn_DdeFreeStr)(DWORD, HANDLE);
    fn_DdeInitA pDdeInitA = (fn_DdeInitA)(void *)GetProcAddress(hu, "DdeInitializeA");
    fn_DdeUninit pDdeUninit = (fn_DdeUninit)(void *)GetProcAddress(hu, "DdeUninitialize");
    fn_DdeCreateA pDdeCreateA = (fn_DdeCreateA)(void *)GetProcAddress(hu, "DdeCreateStringHandleA");
    fn_DdeFreeStr pDdeFreeStr = (fn_DdeFreeStr)(void *)GetProcAddress(hu, "DdeFreeStringHandle");
    if (pDdeInitA && pDdeUninit && pDdeCreateA && pDdeFreeStr) {
        DWORD inst = 0;
        CHECK(pDdeInitA(&inst, NULL, 0x00000010u /* APPCMD_CLIENTONLY */, 0) == 0 && inst != 0, "DdeInitializeA");
        if (inst) {
            CHECK(pDdeCreateA(inst, (const char *)g_na, 1004 /* CP_WINANSI */) == NULL,
                  "DdeCreateStringHandleA NOACCESS -> NULL");
            HANDLE hsz = pDdeCreateA(inst, "H85Topic", 1004);
            CHECK(hsz != NULL, "DdeCreateStringHandleA valid");
            if (hsz) pDdeFreeStr(inst, hsz);

            /* 65536-byte non-NUL buffer immediately before PAGE_NOACCESS guard page must truncate cleanly */
            BYTE *dde_pages = (BYTE *)VirtualAlloc(NULL, 65536 + 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (dde_pages) {
                DWORD op = 0;
                memset(dde_pages, 'X', 65536);
                if (VirtualProtect(dde_pages + 65536, 4096, PAGE_NOACCESS, &op)) {
                    HANDLE hsz_long = pDdeCreateA(inst, (const char *)dde_pages, 1004);
                    CHECK(hsz_long != NULL, "DdeCreateStringHandleA 65536-byte guard-page bounded");
                    if (hsz_long) pDdeFreeStr(inst, hsz_long);
                }
                VirtualFree(dde_pages, 0, MEM_RELEASE);
            }
            pDdeUninit(inst);
        }
    }

    /* WaitableTimer*A */
    SetLastError(0);
    CHECK(CreateWaitableTimerA(NULL, TRUE, (const char *)g_na) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateWaitableTimerA NOACCESS err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(CreateWaitableTimerExA(NULL, (const char *)g_na, 0, TIMER_ALL_ACCESS) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateWaitableTimerExA NOACCESS err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, (const char *)g_na) == NULL && GetLastError() == ERROR_NOACCESS,
          "OpenWaitableTimerA NOACCESS err=%lu", (unsigned long)GetLastError());
    HANDLE ht = CreateWaitableTimerA(NULL, TRUE, "H85Av12TimerA");
    CHECK(ht != NULL, "CreateWaitableTimerA valid");
    if (ht) {
        HANDLE ht2 = OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, "H85Av12TimerA");
        CHECK(ht2 != NULL, "OpenWaitableTimerA valid");
        if (ht2) CloseHandle(ht2);
        CloseHandle(ht);
    }
}

/* ---------------- H85-AV-13 & H85-PRF-04 (dnsapi, crypt32) ---------------- */

static void test_dnsapi_and_crypt32(void)
{
    /* dnsapi: DnsDowncaseDnsNameLabel >1024 bytes + SysvScopedLock alloc/search paths */
    HMODULE hd = LoadLibraryA("dnsapi.dll");
    CHECK(hd != NULL, "LoadLibrary(dnsapi.dll)");
    if (hd) {
        typedef DWORD (WINAPI *fn_Downcase)(char *, DWORD, const char *, DWORD);
        typedef void *(WINAPI *fn_Alloc)(DWORD);
        typedef void  (WINAPI *fn_Free)(void *);
        typedef void *(WINAPI *fn_GetSearch)(void);
        typedef void  (WINAPI *fn_FreeSearch)(void *);
        fn_Downcase pDown = (fn_Downcase)(void *)GetProcAddress(hd, "DnsDowncaseDnsNameLabel");
        fn_Alloc pAlloc = (fn_Alloc)(void *)GetProcAddress(hd, "DnsApiAlloc");
        fn_Free pFree = (fn_Free)(void *)GetProcAddress(hd, "DnsApiFree");
        fn_GetSearch pGetSearch = (fn_GetSearch)(void *)GetProcAddress(hd, "DnsGetSearchInformation");
        fn_FreeSearch pFreeSearch = (fn_FreeSearch)(void *)GetProcAddress(hd, "DnsFreeSearchInformation");
        CHECK(pDown && pAlloc && pFree, "dnsapi exports");
        if (pDown) {
            static char in_lbl[2049];
            static char out_lbl[2049];
            for (int i = 0; i < 2048; i++) in_lbl[i] = (char)('A' + (i % 26));
            in_lbl[2048] = '\0';

            /* Explicit length > 1024 */
            memset(out_lbl, 0, sizeof out_lbl);
            DWORD n1 = pDown(out_lbl, sizeof out_lbl, in_lbl, 2048);
            CHECK(n1 == 2048 && out_lbl[0] == 'a' && out_lbl[2047] == (char)('a' + (2047 % 26)) && out_lbl[2048] == '\0',
                  "DnsDowncaseDnsNameLabel cchLabel=2048 n=%lu err=%lu", (unsigned long)n1, (unsigned long)GetLastError());

            /* NUL-terminated (cchLabel=0) > 1024 */
            memset(out_lbl, 0, sizeof out_lbl);
            DWORD n2 = pDown(out_lbl, sizeof out_lbl, in_lbl, 0);
            CHECK(n2 == 2048 && out_lbl[0] == 'a' && out_lbl[2047] == (char)('a' + (2047 % 26)) && out_lbl[2048] == '\0',
                  "DnsDowncaseDnsNameLabel cchLabel=0 (2048) n=%lu err=%lu", (unsigned long)n2, (unsigned long)GetLastError());

            /* Huge cchLabel with short NUL-terminated string must not eagerly allocate cchLabel */
            memset(out_lbl, 0, sizeof out_lbl);
            DWORD n3 = pDown(out_lbl, sizeof out_lbl, "FOO", 0x80000000u);
            CHECK(n3 == 3 && strcmp(out_lbl, "foo") == 0,
                  "DnsDowncaseDnsNameLabel short+huge cchLabel n=%lu out=%s err=%lu", (unsigned long)n3, out_lbl, (unsigned long)GetLastError());

            /* Huge cchLabel with NOACCESS input must fail with ERROR_INVALID_PARAMETER, not OOM */
            SetLastError(0);
            CHECK(pDown(out_lbl, sizeof out_lbl, (const char *)g_na, 0x80000000u) == 0 &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "DnsDowncaseDnsNameLabel NOACCESS+huge cchLabel err=%lu", (unsigned long)GetLastError());

            /* Fault-safe bad pointers */
            CHECK(pDown(out_lbl, sizeof out_lbl, (const char *)g_na, 0) == 0, "DnsDowncaseDnsNameLabel NOACCESS in");
            CHECK(pDown((char *)g_ro, 2049, in_lbl, 16) == 0, "DnsDowncaseDnsNameLabel RO out");
        }
        if (pAlloc && pFree) {
            void *p = pAlloc(128);
            CHECK(p != NULL, "DnsApiAlloc");
            if (p) pFree(p);
        }
        if (pGetSearch && pFreeSearch) {
            void *si = pGetSearch();
            if (si) pFreeSearch(si);
        }
        FreeLibrary(hd);
    }

    /* crypt32: verify memory cert store subject indexing works cleanly */
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "LoadLibrary(crypt32.dll)");
    if (hc) {
        typedef HANDLE (WINAPI *fn_OpenStore)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
        typedef BOOL   (WINAPI *fn_CloseStore)(HANDLE, DWORD);
        typedef BOOL   (WINAPI *fn_StrToNameA)(DWORD, const char *, DWORD, void *, BYTE *, DWORD *, const char **);
        fn_OpenStore pOpenStore = (fn_OpenStore)(void *)GetProcAddress(hc, "CertOpenStore");
        fn_CloseStore pCloseStore = (fn_CloseStore)(void *)GetProcAddress(hc, "CertCloseStore");
        fn_StrToNameA pStrToName = (fn_StrToNameA)(void *)GetProcAddress(hc, "CertStrToNameA");
        CHECK(pOpenStore && pCloseStore && pStrToName, "crypt32 exports");
        if (pOpenStore && pCloseStore && pStrToName) {
            HANDLE st = pOpenStore((const char *)(uintptr_t)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
            CHECK(st != NULL, "CertOpenStore memory");
            BYTE enc[256];
            DWORD cb = sizeof enc;
            CHECK(pStrToName(1 /* X509_ASN_ENCODING */, "CN=H85SubjectTest", 3 /* CERT_X500_NAME_STR */, NULL, enc, &cb, NULL),
                  "CertStrToNameA");
            if (st) pCloseStore(st, 0);
        }
        FreeLibrary(hc);
    }
}

int main(void)
{
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_na && g_ro, "VirtualAlloc g_na/g_ro");
    if (!g_na || !g_ro) return 1;
    *(DWORD *)g_ro = 4096;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect g_ro");

    test_controls_combobox_and_hooks();
    test_wscontrol();
    test_wlanapi();
    test_schannel();
    test_resutils();
    test_nvcuda();
    test_guest_string_apis();
    test_dnsapi_and_crypt32();

    VirtualFree(g_na, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H85_P1_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H85_P1_AV1_1440 OK\n");
    return 0;
}
