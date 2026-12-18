/*
 * Wave 1146: Sweep 95 Win11 26100 parity regression tests across all 5 domains:
 *   1. richedit_rtf: EM_REPLACESEL post-normalization count & empty no-op modify,
 *      EM_STREAMIN truncated RTF HRESULT_FROM_WIN32(ERROR_HANDLE_EOF),
 *      EM_SETTEXTEX zoom reset, ITextRange::FindText*, TOM font/para undo push,
 *      EM_FINDWORDBREAK WB_RIGHT / WB_MOVEWORDRIGHT.
 *   2. comctl_cal_link_ps: ReBar RB_IDTOINDEX/RB_MOVEBAND/RB_GETROWCOUNT,
 *      IPAddress IPM_SETRANGE previous-range return & IPM_SETADDRESS out-of-range skip.
 *   3. uiautomation_msctf: UiaHostProviderFromHwnd ProviderOptions, UIA unknown
 *      programmatic name E_INVALIDARG, CreateTreeWalker(NULL) E_POINTER,
 *      ITfThreadMgr IsThreadFocus & weak AssociateFocus, CreateContext(punk=NULL) ec=0,
 *      Pop(TF_POPF_ALL) empty E_FAIL, FindClosestCategory ulCount==0 S_OK,
 *      GetDisplayAttributeInfo E_FAIL, IsEnabledLanguageProfile default TRUE,
 *      ChangeCurrentLanguage(0) E_FAIL.
 *   4. ktmw32_tx: CreateTransaction non-zero IsolationLevel, GetTransactionInformation
 *      ERROR_MORE_DATA, CreateTransactionManager/CreateResourceManager option validation,
 *      RecoverTransactionManager volatile FALSE, RecoverResourceManager END_OF_LOG +
 *      2PC Commit/Rollback notification delivery via GetNotificationResourceManager.
 *   5. ole32_comcat_disp: IMalloc::DidAlloc, ICatRegister/ICatInformation error codes,
 *      DataCache::DiscardCache(DISCARDCACHE_SAVEIFDIRTY) OLE_E_NOSTORAGE,
 *      SafeArrayAllocDescriptorEx cbElements==0 & no-crash Put/GetElement E_INVALIDARG,
 *      VarBstrFromBool "True"/"False" with dwFlags==0.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <oleauto.h>
#include <comcat.h>
#include <richedit.h>
#include <tom.h>
#include <commctrl.h>
#include <uiautomation.h>
#include <msctf.h>
#include <ktmw32.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    const BYTE *src;
    LONG len;
    LONG pos;
} RE_STREAM;

static DWORD CALLBACK re_stream_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    RE_STREAM *st = (RE_STREAM *)cookie;
    LONG rem = st->len - st->pos;
    if (rem <= 0) { *pcb = 0; return 0; }
    if (cb > rem) cb = rem;
    memcpy(buf, st->src + st->pos, (size_t)cb);
    st->pos += cb;
    *pcb = cb;
    return 0;
}

static LRESULT CALLBACK host_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

static HWND make_host(const WCHAR *cls)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = host_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    RegisterClassExW(&wc);
    return CreateWindowExW(0, cls, L"w1146", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300,
                           NULL, NULL, wc.hInstance, NULL);
}

static void test_richedit(void)
{
    static const GUID kIID_ITextDocument = {
        0x8CC497C0u, 0xA1DFu, 0x11CEu, { 0x80u, 0x98u, 0x00u, 0xAAu, 0x00u, 0x47u, 0xBEu, 0x5Du }
    };
    HMODULE m50 = LoadLibraryA("msftedit.dll");
    HMODULE m20 = LoadLibraryA("riched20.dll");
    CHECK(m50 != NULL && m20 != NULL, "load msftedit/riched20");
    HWND host = make_host(L"W1146ReHost");
    CHECK(host != NULL, "re host");

    DWORD sty = WS_CHILD | ES_MULTILINE | ES_AUTOHSCROLL | ES_AUTOVSCROLL;
    HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"", sty, 0, 0, 360, 180,
                              host, (HMENU)101, GetModuleHandleW(NULL), NULL);
    CHECK(re != NULL, "RICHEDIT50W create");
    if (!re) { DestroyWindow(host); return; }

    /* 1. EM_REPLACESEL: post-normalization length (\r\n -> \r) */
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"");
    LRESULT r = SendMessageW(re, EM_REPLACESEL, TRUE, (LPARAM)L"LineA\r\nLineB");
    CHECK(r == 11, "EM_REPLACESEL returns post-normalization char count 11");

    /* 2. EM_REPLACESEL(L"") on empty selection does not set modify flag */
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"");
    SendMessageW(re, EM_SETMODIFY, FALSE, 0);
    r = SendMessageW(re, EM_REPLACESEL, FALSE, (LPARAM)L"");
    CHECK(r == 0, "EM_REPLACESEL empty returns 0");
    CHECK(SendMessageW(re, EM_GETMODIFY, 0, 0) == 0, "EM_REPLACESEL empty no-op keeps modify=0");

    /* 3. EM_STREAMIN truncated RTF sets ERROR_HANDLE_EOF HRESULT */
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"Prefix");
    {
        const char *bad_rtf = "{\\rtf1\\ansi broken_rtf_missing_brace";
        RE_STREAM st = { (const BYTE *)bad_rtf, (LONG)strlen(bad_rtf), 0 };
        EDITSTREAM es = { (DWORD_PTR)&st, 0, re_stream_in_cb };
        r = SendMessageW(re, EM_STREAMIN, SF_RTF | SFF_SELECTION, (LPARAM)&es);
        CHECK(r == 24, "truncated RTF inserts 24 chars");
        CHECK(es.dwError == 0x80070026u, "truncated RTF sets es.dwError = 0x80070026");
    }

    /* 4. EM_SETTEXTEX(ST_DEFAULT) resets zoom to 0/0 */
    CHECK(SendMessageW(re, EM_SETZOOM, 2, 1) == TRUE, "EM_SETZOOM 2/1");
    {
        SETTEXTEX ste = { ST_DEFAULT, 1200 };
        LONG zn = -1, zd = -1;
        SendMessageW(re, EM_SETTEXTEX, (WPARAM)&ste, (LPARAM)L"Fresh");
        CHECK(SendMessageW(re, EM_SETZOOM, 100, 1) == FALSE, "EM_SETZOOM 100/1 fails");
        CHECK(SendMessageW(re, EM_GETZOOM, (WPARAM)&zn, (LPARAM)&zd) == TRUE && zn == 0 && zd == 0,
              "EM_SETTEXTEX resets zoom to 0/0");
    }

    /* 5. EM_FINDWORDBREAK WB_MOVEWORDRIGHT past end & WB_RIGHT across [INS] */
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"TOM");
    CHECK(SendMessageW(re, EM_FINDWORDBREAK, WB_MOVEWORDRIGHT, 6) == 4,
          "WB_MOVEWORDRIGHT past end returns len+1 (4)");
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"StreamOne\r\nLineTwo[INS]TOM");
    CHECK(SendMessageW(re, EM_FINDWORDBREAK, WB_RIGHT, 17) == 22,
          "WB_RIGHT at '[' advances past ']' to 22");

    /* 6. TOM ITextRange::FindText + ITextFont/ITextPara undo push */
    IUnknown *unk = NULL;
    CHECK(SendMessageW(re, EM_GETOLEINTERFACE, 0, (LPARAM)&unk) && unk != NULL, "EM_GETOLEINTERFACE");
    if (unk) {
        ITextDocument *doc = NULL;
        HRESULT hr = IUnknown_QueryInterface(unk, &kIID_ITextDocument, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "QI ITextDocument");
        if (doc) {
            SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"Alpha beta gamma");
            SendMessageW(re, EM_SETUNDOLIMIT, 16, 0);
            SendMessageW(re, EM_EMPTYUNDOBUFFER, 0, 0);
            CHECK(SendMessageW(re, EM_CANUNDO, 0, 0) == 0, "CANUNDO initially 0");

            ITextRange *rng = NULL;
            CHECK(ITextDocument_Range(doc, 0, 0, &rng) == S_OK && rng != NULL, "Range(0,0)");
            if (rng) {
                BSTR pat = SysAllocString(L"e");
                long flen = -1, ch = -1;
                CHECK(ITextRange_FindText(rng, pat, tomForward, 0, &flen) == S_OK && flen == 1,
                      "ITextRange::FindText finds 'e'");
                CHECK(ITextRange_GetChar(rng, &ch) == S_OK && ch == L'e', "GetChar == 'e'");
                SysFreeString(pat);

                BSTR miss = SysAllocString(L"zzzz");
                flen = -1;
                CHECK(ITextRange_FindText(rng, miss, tomForward, 0, &flen) == S_FALSE && flen == 0,
                      "ITextRange::FindText missing -> S_FALSE");
                SysFreeString(miss);

                ITextFont *fnt = NULL;
                if (SUCCEEDED(ITextRange_GetFont(rng, &fnt)) && fnt) {
                    CHECK(ITextFont_SetBold(fnt, tomTrue) == S_OK, "ITextFont::SetBold");
                    ITextFont_Release(fnt);
                }
                CHECK(SendMessageW(re, EM_CANUNDO, 0, 0) == 1, "ITextFont edit pushes undo");
                ITextRange_Release(rng);
            }
            ITextDocument_Release(doc);
        }
        IUnknown_Release(unk);
    }

    DestroyWindow(host);
    UnregisterClassW(L"W1146ReHost", GetModuleHandleW(NULL));
}

static void test_comctl(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_COOL_CLASSES | ICC_INTERNET_CLASSES };
    InitCommonControlsEx(&icc);
    HWND host = make_host(L"W1146CcHost");
    CHECK(host != NULL, "cc host");

    /* 1. ReBar: RB_IDTOINDEX, RB_MOVEBAND, RB_GETROWCOUNT */
    HWND rbr = CreateWindowExW(0, REBARCLASSNAMEW, L"", WS_CHILD | RBS_VARHEIGHT | CCS_NODIVIDER,
                               0, 0, 360, 60, host, (HMENU)201, GetModuleHandleW(NULL), NULL);
    CHECK(rbr != NULL, "ReBar create");
    if (rbr) {
        CHECK(SendMessageW(rbr, RB_IDTOINDEX, 999, 0) == -1, "RB_IDTOINDEX empty -> -1");
        CHECK(SendMessageW(rbr, RB_GETROWCOUNT, 0, 0) == 0, "RB_GETROWCOUNT empty -> 0");

        REBARBANDINFOW rbi;
        memset(&rbi, 0, sizeof(rbi));
        rbi.cbSize = REBARBANDINFOW_V6_SIZE;
        rbi.fMask = RBBIM_STYLE | RBBIM_TEXT | RBBIM_ID | RBBIM_SIZE;
        rbi.fStyle = RBBS_GRIPPERALWAYS;
        rbi.lpText = (LPWSTR)L"Band0";
        rbi.wID = 110;
        rbi.cx = 80;
        CHECK(SendMessageW(rbr, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) != 0, "insert Band0");
        rbi.lpText = (LPWSTR)L"Band7";
        rbi.wID = 117;
        CHECK(SendMessageW(rbr, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) != 0, "insert Band7");

        CHECK(SendMessageW(rbr, RB_IDTOINDEX, 110, 0) == 0, "RB_IDTOINDEX 110 == 0");
        CHECK(SendMessageW(rbr, RB_IDTOINDEX, 117, 0) == 1, "RB_IDTOINDEX 117 == 1");
        CHECK(SendMessageW(rbr, RB_IDTOINDEX, 999, 0) == -1, "RB_IDTOINDEX unknown == -1");
        CHECK(SendMessageW(rbr, RB_GETROWCOUNT, 0, 0) == 1, "RB_GETROWCOUNT 1 visible row");

        CHECK(SendMessageW(rbr, RB_MOVEBAND, 0, 1) == TRUE, "RB_MOVEBAND(0, 1) succeeds");
        CHECK(SendMessageW(rbr, RB_MOVEBAND, 0, 5) == FALSE, "RB_MOVEBAND OOB fails");
        CHECK(SendMessageW(rbr, RB_IDTOINDEX, 117, 0) == 0, "Band7 moved to index 0");
        CHECK(SendMessageW(rbr, RB_IDTOINDEX, 110, 0) == 1, "Band0 moved to index 1");

        SendMessageW(rbr, RB_SHOWBAND, 0, FALSE);
        SendMessageW(rbr, RB_SHOWBAND, 1, FALSE);
        CHECK(SendMessageW(rbr, RB_GETROWCOUNT, 0, 0) == 0, "RB_GETROWCOUNT all hidden == 0");
        SendMessageW(rbr, RB_SHOWBAND, 0, TRUE);
        CHECK(SendMessageW(rbr, RB_GETROWCOUNT, 0, 0) == 1, "RB_GETROWCOUNT 1 shown == 1");
    }

    /* 2. IPAddress: IPM_SETRANGE returns prev range; IPM_SETADDRESS skips out-of-range fields */
    HWND ip = CreateWindowExW(0, WC_IPADDRESSW, L"", WS_CHILD,
                              0, 0, 160, 24, host, (HMENU)202, GetModuleHandleW(NULL), NULL);
    CHECK(ip != NULL, "IPAddress create");
    if (ip) {
        DWORD got = 0;
        LRESULT prev = SendMessageW(ip, IPM_SETRANGE, 3, MAKEIPRANGE(48, 173));
        CHECK(prev == MAKEIPRANGE(0, 255), "IPM_SETRANGE returns prev range 0xFF00 (65280)");
        SendMessageW(ip, IPM_SETADDRESS, 0, (LPARAM)MAKEIPADDRESS(10, 250, 128, 5));
        LRESULT n = SendMessageW(ip, IPM_GETADDRESS, 0, (LPARAM)&got);
        CHECK(n == 3 && got == (DWORD)MAKEIPADDRESS(10, 250, 128, 0),
              "out-of-range blank field stays blank");

        SendMessageW(ip, IPM_SETRANGE, 3, MAKEIPRANGE(0, 255));
        SendMessageW(ip, IPM_SETADDRESS, 0, (LPARAM)MAKEIPADDRESS(0xA7, 0x5A, 0x91, 0x2E));
        SendMessageW(ip, IPM_SETRANGE, 0, MAKEIPRANGE(30, 119));
        SendMessageW(ip, IPM_SETADDRESS, 0, (LPARAM)MAKEIPADDRESS(10, 250, 128, 5));
        n = SendMessageW(ip, IPM_GETADDRESS, 0, (LPARAM)&got);
        CHECK(n == 4 && got == (DWORD)MAKEIPADDRESS(0xA7, 250, 128, 5),
              "out-of-range field keeps previous value 0xA7");
    }

    DestroyWindow(host);
    UnregisterClassW(L"W1146CcHost", GetModuleHandleW(NULL));
}

static void test_uia_msctf(void)
{
    static const GUID kCLSID_CUIAutomation = {
        0xFF48DBA4u, 0x60EFu, 0x4201u, { 0xAAu, 0x87u, 0x54u, 0x10u, 0x3Eu, 0xEFu, 0x59u, 0x4Eu }
    };
    static const GUID kIID_IUIAutomation = {
        0x30CBE57Du, 0xD9D0u, 0x452Au, { 0xABu, 0x13u, 0x7Au, 0xC5u, 0xACu, 0x48u, 0x25u, 0xEEu }
    };
    static const GUID kBogus = {
        0xDEAD1001u, 0x5566u, 0x7788u, { 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x01u }
    };
    static const GUID kCat0 = {
        0x34745C63u, 0xB2F0u, 0x4784u, { 0x8Bu, 0x67u, 0x5Eu, 0x12u, 0xC8u, 0x70u, 0x1Au, 0x31u }
    };

    HWND host = make_host(L"W1146UiaHost");
    CHECK(host != NULL, "uia host");

    /* UIA */
    HMODULE mu = LoadLibraryA("uiautomationcore.dll");
    CHECK(mu != NULL, "load uiautomationcore");
    if (mu) {
        HRESULT (WINAPI *pHost)(HWND, IRawElementProviderSimple **) =
            (void *)GetProcAddress(mu, "UiaHostProviderFromHwnd");
        IRawElementProviderSimple *prov = NULL;
        CHECK(pHost && pHost(host, &prov) == S_OK && prov != NULL, "UiaHostProviderFromHwnd");
        if (prov) {
            enum ProviderOptions po = 0;
            CHECK(IRawElementProviderSimple_get_ProviderOptions(prov, &po) == S_OK &&
                  po == ProviderOptions_ServerSideProvider,
                  "UiaHostProviderFromHwnd ProviderOptions == 2 (ServerSideProvider)");
            IRawElementProviderSimple_Release(prov);
        }
    }

    IUIAutomation *uia = NULL;
    CHECK(CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER,
                           &kIID_IUIAutomation, (void **)&uia) == S_OK && uia != NULL,
          "CoCreateInstance CUIAutomation");
    if (uia) {
        BSTR b = (BSTR)(UINT_PTR)1;
        CHECK(IUIAutomation_GetPropertyProgrammaticName(uia, 99999, &b) == E_INVALIDARG && b == NULL,
              "GetPropertyProgrammaticName(99999) -> E_INVALIDARG + NULL");
        b = (BSTR)(UINT_PTR)1;
        CHECK(IUIAutomation_GetPatternProgrammaticName(uia, 99999, &b) == E_INVALIDARG && b == NULL,
              "GetPatternProgrammaticName(99999) -> E_INVALIDARG + NULL");
        IUIAutomationTreeWalker *tw = NULL;
        CHECK(IUIAutomation_CreateTreeWalker(uia, NULL, &tw) == E_POINTER && tw == NULL,
              "CreateTreeWalker(NULL) -> E_POINTER");
        IUIAutomation_Release(uia);
    }

    /* MSCTF */
    HMODULE mc = LoadLibraryA("msctf.dll");
    CHECK(mc != NULL, "load msctf");
    if (mc) {
        HRESULT (WINAPI *pTM)(ITfThreadMgr **) = (void *)GetProcAddress(mc, "TF_CreateThreadMgr");
        HRESULT (WINAPI *pCat)(ITfCategoryMgr **) = (void *)GetProcAddress(mc, "TF_CreateCategoryMgr");
        HRESULT (WINAPI *pDam)(ITfDisplayAttributeMgr **) = (void *)GetProcAddress(mc, "TF_CreateDisplayAttributeMgr");
        HRESULT (WINAPI *pIpp)(ITfInputProcessorProfiles **) = (void *)GetProcAddress(mc, "TF_CreateInputProcessorProfiles");

        ITfThreadMgr *tm = NULL;
        CHECK(pTM && pTM(&tm) == S_OK && tm != NULL, "TF_CreateThreadMgr");
        if (tm) {
            TfClientId cid = 0;
            BOOL foc = TRUE;
            CHECK(ITfThreadMgr_Activate(tm, &cid) == S_OK && cid != 0, "Activate");
            CHECK(ITfThreadMgr_IsThreadFocus(tm, &foc) == S_OK && foc == FALSE,
                  "IsThreadFocus FALSE when activated without focus");

            ITfDocumentMgr *dm = NULL, *dm2 = NULL, *prev = NULL;
            CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL, "CreateDocumentMgr 1");
            CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm2) == S_OK && dm2 != NULL, "CreateDocumentMgr 2");
            if (dm && dm2) {
                /* CreateContext with punk==NULL -> ec==0; Pop(TF_POPF_ALL) on empty -> E_FAIL */
                ITfContext *ctx = NULL;
                TfEditCookie ec = 99;
                CHECK(ITfDocumentMgr_Pop(dm, TF_POPF_ALL) == E_FAIL, "Pop(TF_POPF_ALL) empty -> E_FAIL");
                CHECK(ITfDocumentMgr_CreateContext(dm, cid, 0, NULL, &ctx, &ec) == S_OK && ctx != NULL && ec == 0,
                      "CreateContext(punk=NULL) sets ec=0");
                if (ctx) ITfContext_Release(ctx);

                /* AssociateFocus weak ref: releasing dm clears association */
                CHECK(ITfThreadMgr_AssociateFocus(tm, host, dm, &prev) == S_OK && prev == NULL, "AssociateFocus 1");
                ITfDocumentMgr_Release(dm);
                dm = NULL;
                prev = (ITfDocumentMgr *)(UINT_PTR)1;
                CHECK(ITfThreadMgr_AssociateFocus(tm, host, dm2, &prev) == S_OK && prev == NULL,
                      "AssociateFocus after dm release sees prev == NULL");
                CHECK(ITfThreadMgr_AssociateFocus(tm, host, NULL, &prev) == S_OK && prev == dm2,
                      "AssociateFocus returns live dm2");
                if (prev) ITfDocumentMgr_Release(prev);
            }
            if (dm) ITfDocumentMgr_Release(dm);
            if (dm2) ITfDocumentMgr_Release(dm2);
            ITfThreadMgr_Deactivate(tm);
            ITfThreadMgr_Release(tm);
        }

        ITfCategoryMgr *cat = NULL;
        if (pCat && pCat(&cat) == S_OK && cat) {
            GUID out_cat = kCat0;
            const GUID *list[1] = { &kCat0 };
            CHECK(ITfCategoryMgr_FindClosestCategory(cat, &kBogus, &out_cat, list, 0) == S_OK,
                  "FindClosestCategory ulCount==0 -> S_OK");
            CHECK(ITfCategoryMgr_FindClosestCategory(cat, &kBogus, &out_cat, list, 1) == S_FALSE,
                  "FindClosestCategory ulCount==1 unmatched -> S_FALSE");
            ITfCategoryMgr_Release(cat);
        }

        ITfDisplayAttributeMgr *dam = NULL;
        if (pDam && pDam(&dam) == S_OK && dam) {
            ITfDisplayAttributeInfo *info = NULL;
            CHECK(ITfDisplayAttributeMgr_GetDisplayAttributeInfo(dam, &kBogus, &info, NULL) == E_FAIL && !info,
                  "GetDisplayAttributeInfo unknown -> E_FAIL");
            ITfDisplayAttributeMgr_Release(dam);
        }

        ITfInputProcessorProfiles *ipp = NULL;
        if (pIpp && pIpp(&ipp) == S_OK && ipp) {
            BOOL en = FALSE;
            CHECK(ITfInputProcessorProfiles_IsEnabledLanguageProfile(ipp, &kBogus, 0x0409, &kBogus, &en) == S_OK && en == TRUE,
                  "IsEnabledLanguageProfile unknown -> S_OK + TRUE");
            CHECK(ITfInputProcessorProfiles_ChangeCurrentLanguage(ipp, 0) == E_FAIL,
                  "ChangeCurrentLanguage(0) -> E_FAIL");
            ITfInputProcessorProfiles_Release(ipp);
        }
    }

    DestroyWindow(host);
    UnregisterClassW(L"W1146UiaHost", GetModuleHandleW(NULL));
}

static void test_ktm(void)
{
    HMODULE m = LoadLibraryA("ktmw32.dll");
    CHECK(m != NULL, "load ktmw32");
    if (!m) return;

    HANDLE (WINAPI *pCTx)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR) = (void *)GetProcAddress(m, "CreateTransaction");
    BOOL (WINAPI *pGTI)(HANDLE, PDWORD, PDWORD, PDWORD, PDWORD, DWORD, LPWSTR) = (void *)GetProcAddress(m, "GetTransactionInformation");
    BOOL (WINAPI *pComA)(HANDLE) = (void *)GetProcAddress(m, "CommitTransactionAsync");
    BOOL (WINAPI *pRbA)(HANDLE) = (void *)GetProcAddress(m, "RollbackTransactionAsync");
    HANDLE (WINAPI *pCTM)(LPSECURITY_ATTRIBUTES, LPWSTR, ULONG, ULONG) = (void *)GetProcAddress(m, "CreateTransactionManager");
    BOOL (WINAPI *pRTM)(HANDLE) = (void *)GetProcAddress(m, "RecoverTransactionManager");
    HANDLE (WINAPI *pCRM)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, HANDLE, LPWSTR) = (void *)GetProcAddress(m, "CreateResourceManager");
    BOOL (WINAPI *pRRM)(HANDLE) = (void *)GetProcAddress(m, "RecoverResourceManager");
    HANDLE (WINAPI *pCEn)(LPSECURITY_ATTRIBUTES, HANDLE, HANDLE, NOTIFICATION_MASK, DWORD, PVOID) = (void *)GetProcAddress(m, "CreateEnlistment");
    BOOL (WINAPI *pGNR)(HANDLE, PTRANSACTION_NOTIFICATION, ULONG, DWORD, PULONG) = (void *)GetProcAddress(m, "GetNotificationResourceManager");
    BOOL (WINAPI *pPPC)(HANDLE, PLARGE_INTEGER) = (void *)GetProcAddress(m, "PrePrepareComplete");
    BOOL (WINAPI *pPC)(HANDLE, PLARGE_INTEGER) = (void *)GetProcAddress(m, "PrepareComplete");
    BOOL (WINAPI *pCC)(HANDLE, PLARGE_INTEGER) = (void *)GetProcAddress(m, "CommitComplete");
    BOOL (WINAPI *pRC)(HANDLE, PLARGE_INTEGER) = (void *)GetProcAddress(m, "RollbackComplete");

    /* 1. CreateTransaction accepts non-zero IsolationLevel; GetTransactionInformation returns ERROR_MORE_DATA */
    HANDLE tx = pCTx(NULL, NULL, 0, 0x1234, 0, 5000, L"tx_12345");
    CHECK(tx != INVALID_HANDLE_VALUE && tx != NULL, "CreateTransaction iso=0x1234 succeeds");
    if (tx && tx != INVALID_HANDLE_VALUE) {
        WCHAR small_buf[4];
        DWORD out = 0, iso = 0, isof = 0, to = 0;
        SetLastError(0);
        BOOL ok = pGTI(tx, &out, &iso, &isof, &to, 4, small_buf);
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA, "GetTransactionInformation small desc -> ERROR_MORE_DATA");
        CloseHandle(tx);
    }

    /* 2. Invalid CreateOptions on TM and RM -> ERROR_INVALID_PARAMETER; RecoverTM on volatile -> FALSE */
    SetLastError(0);
    CHECK(pCTM(NULL, NULL, 0x40000000u, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateTransactionManager bad opts -> 87");
    HANDLE tm = pCTM(NULL, NULL, TRANSACTION_MANAGER_VOLATILE, 0);
    CHECK(tm != INVALID_HANDLE_VALUE && tm != NULL, "CreateTransactionManager volatile");
    CHECK(pRTM(tm) == FALSE, "RecoverTransactionManager on volatile TM -> FALSE");

    GUID rmg = { 0x11469999u, 0x1234u, 0x5678u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    SetLastError(0);
    CHECK(pCRM(NULL, &rmg, 0x80000000u, tm, L"badrm") == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateResourceManager bad opts -> 87");

    HANDLE rm = pCRM(NULL, &rmg, RESOURCE_MANAGER_VOLATILE, tm, L"w1146rm");
    CHECK(rm != INVALID_HANDLE_VALUE && rm != NULL, "CreateResourceManager volatile");
    CHECK(pRRM(rm) == TRUE, "RecoverResourceManager");

    /* 3. Notifications: END_OF_LOG (0x2000), 2PC commit (1, 2, 4), rollback (8), then timeout (1460) */
    BYTE nbuf[128];
    PTRANSACTION_NOTIFICATION tn = (PTRANSACTION_NOTIFICATION)nbuf;
    ULONG rlen = 0;
    CHECK(pGNR(rm, tn, sizeof(nbuf), 0, &rlen) == TRUE &&
          tn->TransactionNotification == 0x2000u && tn->TransactionKey == NULL &&
          rlen == sizeof(TRANSACTION_NOTIFICATION),
          "RecoverResourceManager delivers END_OF_LOG (0x2000)");

    HANDLE tx_c = pCTx(NULL, NULL, 0, 0, 0, 5000, L"c");
    HANDLE en_c = pCEn(NULL, rm, tx_c,
                       TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE |
                       TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK,
                       0, (PVOID)(ULONG_PTR)0x777u);
    CHECK(en_c != INVALID_HANDLE_VALUE, "CreateEnlistment commit");
    CHECK(pComA(tx_c) && pPPC(en_c, NULL) && pPC(en_c, NULL) && pCC(en_c, NULL), "2PC commit sequence");
    CloseHandle(en_c);
    CloseHandle(tx_c);

    HANDLE tx_r = pCTx(NULL, NULL, 0, 0, 0, 5000, L"r");
    HANDLE en_r = pCEn(NULL, rm, tx_r,
                       TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE |
                       TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK,
                       0, (PVOID)(ULONG_PTR)0x777u);
    CHECK(pRbA(tx_r) && pRC(en_r, NULL), "rollback sequence");
    CloseHandle(en_r);
    CloseHandle(tx_r);

    static const ULONG expect_n[4] = { 1u, 2u, 4u, 8u };
    for (int i = 0; i < 4; i++) {
        memset(nbuf, 0, sizeof(nbuf));
        rlen = 0;
        CHECK(pGNR(rm, tn, sizeof(nbuf), 0, &rlen) == TRUE &&
              tn->TransactionNotification == expect_n[i] &&
              (ULONG_PTR)tn->TransactionKey == 0x777u &&
              rlen == sizeof(TRANSACTION_NOTIFICATION),
              "2PC/rollback notification matches Win11");
    }
    SetLastError(0);
    CHECK(pGNR(rm, tn, sizeof(nbuf), 0, &rlen) == FALSE && GetLastError() == ERROR_TIMEOUT,
          "empty RM queue returns ERROR_TIMEOUT (1460)");

    CloseHandle(rm);
    CloseHandle(tm);
}

static void test_ole(void)
{
    static const GUID kCLSID_StdCompCatMgr = {
        0x0002E005u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
    };
    static const GUID kIID_ICatInformation = {
        0x0002E013u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
    };
    static const GUID kIID_ICatRegister = {
        0x0002E012u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
    };
    static const GUID kIID_IOleCache2 = {
        0x00000128u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
    };
    static const GUID kDummyClsid = {
        0x11461111u, 0x2222u, 0x3333u, { 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu }
    };
    static const GUID kDummyCat = {
        0x1146CCCCu, 0xDDDDu, 0xEEEEu, { 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u }
    };

    /* 1. IMalloc::DidAlloc */
    IMalloc *mal = NULL;
    CHECK(CoGetMalloc(1, &mal) == S_OK && mal != NULL, "CoGetMalloc");
    if (mal) {
        CHECK(IMalloc_DidAlloc(mal, NULL) == -1, "IMalloc::DidAlloc(NULL) == -1");
        void *p = IMalloc_Alloc(mal, 64);
        CHECK(p != NULL && IMalloc_DidAlloc(mal, p) == 1, "IMalloc::DidAlloc(p) == 1");
        void *p2 = IMalloc_Realloc(mal, p, 128);
        CHECK(p2 != NULL && IMalloc_DidAlloc(mal, p2) == 1, "IMalloc::DidAlloc(p2) == 1");
        IMalloc_Free(mal, p2);
        IMalloc_Release(mal);
    }

    /* 2. ICatRegister / ICatInformation error codes */
    ICatInformation *ci = NULL;
    CHECK(CoCreateInstance(&kCLSID_StdCompCatMgr, NULL, CLSCTX_INPROC_SERVER,
                           &kIID_ICatInformation, (void **)&ci) == S_OK && ci != NULL,
          "CoCreateInstance StdCompCatMgr");
    if (ci) {
        ICatRegister *cr = NULL;
        CATID cat = kDummyCat;
        IEnumGUID *eg = NULL;
        CHECK(ICatInformation_IsClassOfCategories(ci, &kDummyClsid, 0, NULL, 1, &cat) == E_INVALIDARG,
              "IsClassOfCategories(cImplemented=0) -> E_INVALIDARG");
        CHECK(ICatInformation_IsClassOfCategories(ci, &kDummyClsid, 1, NULL, 0, NULL) == E_POINTER,
              "IsClassOfCategories(1, NULL) -> E_POINTER");
        CHECK(ICatInformation_EnumImplCategoriesOfClass(ci, &kDummyClsid, &eg) == REGDB_E_CLASSNOTREG && !eg,
              "EnumImplCategoriesOfClass unregistered -> REGDB_E_CLASSNOTREG");
        CHECK(ICatInformation_EnumReqCategoriesOfClass(ci, &kDummyClsid, &eg) == REGDB_E_CLASSNOTREG && !eg,
              "EnumReqCategoriesOfClass unregistered -> REGDB_E_CLASSNOTREG");
        if (SUCCEEDED(ICatInformation_QueryInterface(ci, &kIID_ICatRegister, (void **)&cr)) && cr) {
            CHECK(ICatRegister_RegisterClassImplCategories(cr, &kDummyClsid, 1, NULL) == E_INVALIDARG,
                  "RegisterClassImplCategories(1, NULL) -> E_INVALIDARG");
            ICatRegister_Release(cr);
        }
        ICatInformation_Release(ci);
    }

    /* 3. DataCache::DiscardCache(DISCARDCACHE_SAVEIFDIRTY) without storage -> OLE_E_NOSTORAGE */
    IOleCache2 *cache = NULL;
    CHECK(CreateDataCache(NULL, &kDummyClsid, &kIID_IOleCache2, (void **)&cache) == S_OK && cache != NULL,
          "CreateDataCache");
    if (cache) {
        CHECK(IOleCache2_DiscardCache(cache, DISCARDCACHE_SAVEIFDIRTY) == OLE_E_NOSTORAGE,
              "DiscardCache(SAVEIFDIRTY) without storage -> OLE_E_NOSTORAGE");
        CHECK(IOleCache2_DiscardCache(cache, DISCARDCACHE_NOSAVE) == S_OK,
              "DiscardCache(NOSAVE) without storage -> S_OK");
        IOleCache2_Release(cache);
    }

    /* 4. SafeArrayAllocDescriptorEx leaves cbElements==0; Put/GetElement returns E_INVALIDARG without AV */
    SAFEARRAY *sa = NULL;
    CHECK(SafeArrayAllocDescriptorEx(VT_BSTR, 1, &sa) == S_OK && sa != NULL && sa->cbElements == 0,
          "SafeArrayAllocDescriptorEx leaves cbElements == 0");
    if (sa) {
        sa->rgsabound[0].lLbound = 0;
        sa->rgsabound[0].cElements = 3;
        CHECK(SafeArrayAllocData(sa) == S_OK, "SafeArrayAllocData on cbElements==0");
        LONG idx = 1;
        BSTR bs = SysAllocString(L"sa_str"), got = NULL;
        CHECK(SafeArrayPutElement(sa, &idx, bs) == E_INVALIDARG, "SafeArrayPutElement cbElements==0 -> E_INVALIDARG");
        CHECK(SafeArrayGetElement(sa, &idx, &got) == E_INVALIDARG && got == NULL,
              "SafeArrayGetElement cbElements==0 -> E_INVALIDARG");
        SysFreeString(bs);
        SafeArrayDestroy(sa);
    }

    /* 5. VarBstrFromBool returns "True"/"False" even when dwFlags==0 */
    BSTR bt = NULL, bf = NULL;
    CHECK(VarBstrFromBool(VARIANT_TRUE, 0x0409, 0, &bt) == S_OK && bt && wcscmp(bt, L"True") == 0,
          "VarBstrFromBool(TRUE, 0) == 'True'");
    CHECK(VarBstrFromBool(VARIANT_FALSE, 0x0409, 0, &bf) == S_OK && bf && wcscmp(bf, L"False") == 0,
          "VarBstrFromBool(FALSE, 0) == 'False'");
    if (bt) SysFreeString(bt);
    if (bf) SysFreeString(bf);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_richedit();
    test_comctl();
    test_uia_msctf();
    test_ktm();
    test_ole();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1146 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1146 OK\n");
    return 0;
}
