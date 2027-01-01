/* Regression test for Bug Hunt 80 Domain 2 Part B:
 *   - H80-AV-04 / H80-AV-05:
 *       urlmon.cpp (CoInternetParseUrl PARSE_URL_FROM_PATH, acp_to_u16_um),
 *       user32_ui_ext.cpp (SetWindowCompositionAttribute TOCTOU + g_comp_attrs OOM probe),
 *       listview.cpp (LVM_SETITEMCOUNT non-ownerdata hint + ownerdata od_state),
 *       wininet.cpp (InternetGetCookieExA/W OOM + fault-safe peek/poke)
 *   - H80-LIM-01:
 *       mshtml_dom.cpp (4 GetIDsOfNames cNames > 64 & >64-char names + fault-safe),
 *       mshtml_location.cpp (Storage GetIDsOfNames cNames > 32 + fault-safe),
 *       mshtml_style.cpp (CurrentStyle GetIDsOfNames cNames > 64 + fault-safe),
 *       mshtml_doc.cpp (GetDispID & DeleteMemberByName >256-char expando + fault-safe),
 *       opencl.cpp (clGetExtensionFunctionAddress* >256-byte name),
 *       shell_ext.cpp (CreateStdAccessibleProxyA/W >256-char class name + fault-safe)
 *   - H80-AV-06:
 *       file_path.cpp (SetCurrentDirectoryW),
 *       msvcrt_io.cpp (fopen/_fdopen),
 *       p3_kernel_sat.cpp (OpenVirtualDisk fault-safe peek/poke)
 *   - H80-PRF-07 (no-op TT_NOSP removal verification):
 *       mshtml_dom.cpp (DomAttr::DispExSub::GetDispID),
 *       mshtml_location.cpp (LocDispExSub::Invoke/InvokeEx),
 *       p2_web_mshtml_classes.cpp (PersistFileSub::QueryInterface),
 *       shlwapi_path.cpp (PathIsRootA / PathIsRootW),
 *       winrt_classes_ext.cpp (PropertySet GetIids)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <wininet.h>
#include <io.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD Attrib;
    void *pvData;
    SIZE_T cbData;
} WCAD_;

static void test_urlmon(void *ro_page, void *na_page)
{
    /* PARSE_URL_FROM_PATH = 10 */
    WCHAR path_buf[4200];
    wcscpy(path_buf, L"C:\\");
    size_t pos = 3;
    while (pos + 20 < 4100) {
        wcscpy(path_buf + pos, L"segment_dir\\");
        pos += 12;
    }
    wcscpy(path_buf + pos, L"file with spaces.txt");

    WCHAR out_buf[8192];
    DWORD out_cch = 0;
    HRESULT hr = CoInternetParseUrl(path_buf, PARSE_URL_FROM_PATH, 0, out_buf, 8192, &out_cch, 0);
    CHECK(hr == S_OK && out_cch > 4100 && wcsncmp(out_buf, L"file:///", 8) == 0,
          "CoInternetParseUrl(PARSE_URL_FROM_PATH long) hr=0x%08lx cch=%lu",
          (unsigned long)hr, (unsigned long)out_cch);

    /* Short path */
    out_cch = 0;
    hr = CoInternetParseUrl(L"C:\\test\\a b.txt", PARSE_URL_FROM_PATH, 0, out_buf, 256, &out_cch, 0);
    CHECK(hr == S_OK && wcsstr(out_buf, L"a%20b.txt") != NULL,
          "CoInternetParseUrl(PARSE_URL_FROM_PATH short) hr=0x%08lx", (unsigned long)hr);

    /* URLOpenBlockingStreamA exercises acp_to_u16_um + tt_peek_guest_astr */
    IStream *stm = (IStream *)(uintptr_t)0x1234;
    hr = URLOpenBlockingStreamA(NULL, (const char *)na_page, &stm, 0, NULL);
    CHECK(hr == E_INVALIDARG && stm == NULL,
          "URLOpenBlockingStreamA(na_page) hr=0x%08lx stm=%p", (unsigned long)hr, (void *)stm);

    hr = URLOpenBlockingStreamA(NULL, "http://127.0.0.1:1/", (IStream **)ro_page, 0, NULL);
    CHECK(hr == E_INVALIDARG, "URLOpenBlockingStreamA(ro_page) hr=0x%08lx", (unsigned long)hr);
}

static void test_user32_comp_attr(void *na_page)
{
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    CHECK(hu32 != NULL, "GetModuleHandle(user32)");
    if (!hu32) return;
    BOOL (WINAPI *pSetWca)(HWND, const WCAD_ *) = (void *)GetProcAddress(hu32, "SetWindowCompositionAttribute");
    BOOL (WINAPI *pGetWca)(HWND, WCAD_ *) = (void *)GetProcAddress(hu32, "GetWindowCompositionAttribute");
    CHECK(pSetWca != NULL && pGetWca != NULL, "Set/GetWindowCompositionAttribute exports");
    if (!pSetWca || !pGetWca) return;

    HWND hw = CreateWindowExA(0, "STATIC", "h80_wca", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowEx STATIC");
    if (!hw) return;

    /* Invalid & unmapped pointers must fail with exact Win32 errors */
    SetLastError(0);
    CHECK(!pSetWca(hw, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetWCA(NULL) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pSetWca(hw, (const WCAD_ *)na_page) && GetLastError() == ERROR_NOACCESS,
          "SetWCA(na_page) gle=%lu", (unsigned long)GetLastError());

    WCAD_ bad_payload = { 19, na_page, 16 };
    SetLastError(0);
    CHECK(!pSetWca(hw, &bad_payload) && GetLastError() == ERROR_NOACCESS,
          "SetWCA(na_page payload) gle=%lu", (unsigned long)GetLastError());

    /* Valid insert (new HWND), second attribute insert, and overwrite existing attribute */
    DWORD v1 = 0x11223344u, v2 = 0x55667788u, v1_new = 0xAABBCCDDu;
    WCAD_ d1 = { 19, &v1, sizeof(v1) };
    WCAD_ d2 = { 26, &v2, sizeof(v2) };
    WCAD_ d1_upd = { 19, &v1_new, sizeof(v1_new) };
    CHECK(pSetWca(hw, &d1) == TRUE, "SetWCA first insert");
    CHECK(pSetWca(hw, &d2) == TRUE, "SetWCA second attrib insert");
    CHECK(pSetWca(hw, &d1_upd) == TRUE, "SetWCA overwrite existing attrib");

    DWORD out1 = 0, out2 = 0;
    WCAD_ g1 = { 19, &out1, sizeof(out1) };
    WCAD_ g2 = { 26, &out2, sizeof(out2) };
    CHECK(pGetWca(hw, &g1) == TRUE && out1 == v1_new, "GetWCA attrib 19=0x%lx", (unsigned long)out1);
    CHECK(pGetWca(hw, &g2) == TRUE && out2 == v2, "GetWCA attrib 26=0x%lx", (unsigned long)out2);

    DestroyWindow(hw);
}

static void test_listview(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    /* Non-ownerdata ListView: LVM_SETITEMCOUNT hint with normal and huge count */
    HWND lv1 = CreateWindowExA(0, WC_LISTVIEWA, "", WS_POPUP | LVS_REPORT,
                               0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(lv1 != NULL, "CreateWindowEx ListView normal");
    if (lv1) {
        CHECK(SendMessageA(lv1, LVM_SETITEMCOUNT, 64, 0) == TRUE, "LVM_SETITEMCOUNT(64) normal");
        CHECK(SendMessageA(lv1, LVM_SETITEMCOUNT, 0x7FFFFFFF, 0) == TRUE, "LVM_SETITEMCOUNT(huge hint) normal");
        DestroyWindow(lv1);
    }

    /* Owner-data ListView: od_state growth, shrink, clear, bounds */
    HWND lv2 = CreateWindowExA(0, WC_LISTVIEWA, "", WS_POPUP | LVS_REPORT | LVS_OWNERDATA,
                               0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(lv2 != NULL, "CreateWindowEx ListView ownerdata");
    if (lv2) {
        SendMessageA(lv2, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_CHECKBOXES, LVS_EX_CHECKBOXES);
        CHECK(SendMessageA(lv2, LVM_SETITEMCOUNT, 50, 0) == TRUE, "LVM_SETITEMCOUNT(0->50)");
        CHECK(SendMessageA(lv2, LVM_GETITEMCOUNT, 0, 0) == 50, "LVM_GETITEMCOUNT==50");
        /* Flip item 49 state so rbegin()->second != def when growing to 200 */
        LVITEMA it;
        memset(&it, 0, sizeof(it));
        it.stateMask = LVIS_SELECTED;
        it.state = LVIS_SELECTED;
        SendMessageA(lv2, LVM_SETITEMSTATE, 49, (LPARAM)&it);
        CHECK(SendMessageA(lv2, LVM_SETITEMCOUNT, 200, 0) == TRUE, "LVM_SETITEMCOUNT(50->200)");
        CHECK(SendMessageA(lv2, LVM_GETITEMSTATE, 49, LVIS_SELECTED) == LVIS_SELECTED, "item 49 stayed selected");
        CHECK(SendMessageA(lv2, LVM_GETITEMSTATE, 150, LVIS_SELECTED) == 0, "item 150 default unselected");
        CHECK(SendMessageA(lv2, LVM_SETITEMCOUNT, 10, 0) == TRUE, "LVM_SETITEMCOUNT(200->10)");
        CHECK(SendMessageA(lv2, LVM_SETITEMCOUNT, 0, 0) == TRUE, "LVM_SETITEMCOUNT(10->0)");
        CHECK(SendMessageA(lv2, LVM_SETITEMCOUNT, (WPARAM)-1, 0) == FALSE, "LVM_SETITEMCOUNT(-1)==FALSE");
        CHECK(SendMessageA(lv2, LVM_SETITEMCOUNT, 100000001, 0) == FALSE, "LVM_SETITEMCOUNT(>100M)==FALSE");
        DestroyWindow(lv2);
    }
}

static void test_wininet_cookies(void *ro_page)
{
    const WCHAR *urlW = L"http://h80-cookie-test.example/path";
    const char *urlA = "http://h80-cookie-test.example/path";
    CHECK(InternetSetCookieW(urlW, L"h80k", L"h80val") == TRUE, "InternetSetCookieW");

    /* Size query W (returns byte count including NUL) */
    DWORD szW = 0;
    CHECK(InternetGetCookieExW(urlW, L"h80k", NULL, &szW, 0, NULL) == TRUE && szW == (12 * sizeof(WCHAR)),
          "InternetGetCookieExW(NULL) szW=%lu", (unsigned long)szW);

    /* Insufficient buffer W */
    WCHAR smallW[4];
    DWORD capW = 4;
    SetLastError(0);
    CHECK(InternetGetCookieExW(urlW, L"h80k", smallW, &capW, 0, NULL) == FALSE &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && capW == (12 * sizeof(WCHAR)),
          "InternetGetCookieExW(short) gle=%lu capW=%lu", (unsigned long)GetLastError(), (unsigned long)capW);

    /* Full buffer W (returns char count including NUL) */
    WCHAR bufW[64];
    capW = 64;
    CHECK(InternetGetCookieExW(urlW, L"h80k", bufW, &capW, 0, NULL) == TRUE &&
          capW == 12 && wcscmp(bufW, L"h80k=h80val") == 0,
          "InternetGetCookieExW(full) capW=%lu buf=%ls", (unsigned long)capW, bufW);

    /* Size query + full buffer A */
    DWORD szA = 0;
    CHECK(InternetGetCookieExA(urlA, "h80k", NULL, &szA, 0, NULL) == TRUE && szA == 12,
          "InternetGetCookieExA(NULL) szA=%lu", (unsigned long)szA);
    char bufA[64];
    DWORD capA = 64;
    CHECK(InternetGetCookieExA(urlA, "h80k", bufA, &capA, 0, NULL) == TRUE &&
          capA == 12 && strcmp(bufA, "h80k=h80val") == 0,
          "InternetGetCookieExA(full) capA=%lu buf=%s", (unsigned long)capA, bufA);

    /* Fault-safe bad pointers: ro_page for len and out */
    SetLastError(0);
    CHECK(InternetGetCookieExW(urlW, L"h80k", bufW, (DWORD *)ro_page, 0, NULL) == FALSE &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "InternetGetCookieExW(ro len) gle=%lu", (unsigned long)GetLastError());

    capW = 64;
    SetLastError(0);
    CHECK(InternetGetCookieExW(urlW, L"h80k", (WCHAR *)ro_page, &capW, 0, NULL) == FALSE &&
          GetLastError() == ERROR_INVALID_PARAMETER && capW == 0,
          "InternetGetCookieExW(ro out) gle=%lu capW=%lu", (unsigned long)GetLastError(), (unsigned long)capW);
}

static void test_mshtml(void *ro_page)
{
    static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    static const GUID kIID_IHTMLDOMNode = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
    static const GUID kIID_IDocumentSelector = { 0x30510462, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
    static const GUID kIID_IHTMLWindow6 = { 0x30510453, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };

    IHTMLDocument2 *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2);
    CHECK(hr == S_OK && doc2 != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc2) return;

    /* Prepare 80-name array (> old 32 and 64 caps) + 120-char and 300-char names (> old 64 and 256 caps) */
    WCHAR name120[128];
    wcscpy(name120, L"data-");
    for (int i = 5; i < 120; i++) name120[i] = L'x';
    name120[120] = 0;

    WCHAR name300[320];
    wcscpy(name300, L"expando_");
    for (int i = 8; i < 300; i++) name300[i] = L'z';
    name300[300] = 0;

    WCHAR w_length[] = L"length";
    WCHAR w_tags[] = L"tags";
    WCHAR *names80[80];
    DISPID ids80[80];

    /* 1. mshtml_doc.cpp: IDispatchEx::GetDispID & DeleteMemberByName with 300-char expando (> 256 cap) */
    IDispatchEx *docEx = NULL;
    hr = IHTMLDocument2_QueryInterface(doc2, &IID_IDispatchEx, (void **)&docEx);
    CHECK(hr == S_OK && docEx != NULL, "HTMLDocument QI IDispatchEx hr=0x%08lx", (unsigned long)hr);
    if (docEx) {
        BSTR b300 = SysAllocString(name300);
        DISPID did1 = -1, did2 = -1;
        hr = IDispatchEx_GetDispID(docEx, b300, 0x2 /* fdexNameEnsure */, &did1);
        CHECK(hr == S_OK && did1 >= 0, "doc GetDispID(300-char, Ensure) hr=0x%08lx did=%ld",
              (unsigned long)hr, (long)did1);

        hr = IDispatchEx_GetDispID(docEx, b300, 0, &did2);
        CHECK(hr == S_OK && did2 == did1, "doc GetDispID(300-char, lookup) hr=0x%08lx did=%ld",
              (unsigned long)hr, (long)did2);

        hr = IDispatchEx_GetDispID(docEx, b300, 0, (DISPID *)ro_page);
        CHECK(hr == E_POINTER, "doc GetDispID(ro_page) hr=0x%08lx", (unsigned long)hr);

        hr = IDispatchEx_DeleteMemberByName(docEx, b300, 0);
        CHECK(hr == S_OK, "doc DeleteMemberByName(300-char) hr=0x%08lx", (unsigned long)hr);

        did2 = 123;
        hr = IDispatchEx_GetDispID(docEx, b300, 0, &did2);
        CHECK(hr == DISP_E_UNKNOWNNAME && did2 == -1,
              "doc GetDispID(300-char after delete) hr=0x%08lx did=%ld", (unsigned long)hr, (long)did2);
        SysFreeString(b300);
        IDispatchEx_Release(docEx);
    }

    /* Create a <div> with a child and a 120-char custom attribute for DOM collection tests */
    BSTR bdiv = SysAllocString(L"div");
    IHTMLElement *divEl = NULL;
    hr = IHTMLDocument2_createElement(doc2, bdiv, &divEl);
    CHECK(hr == S_OK && divEl != NULL, "createElement(div) hr=0x%08lx", (unsigned long)hr);
    if (divEl) {
        /* Set 120-char custom attribute on divEl */
        BSTR battr = SysAllocString(name120);
        VARIANT vval;
        VariantInit(&vval);
        vval.vt = VT_BSTR;
        vval.bstrVal = SysAllocString(L"ok120");
        CHECK(IHTMLElement_setAttribute(divEl, battr, vval, 0) == S_OK, "setAttribute(120-char)");
        VariantClear(&vval);

        /* Attach a child element */
        IHTMLElement *childEl = NULL;
        if (IHTMLDocument2_createElement(doc2, bdiv, &childEl) == S_OK && childEl) {
            IHTMLDOMNode *pnode = NULL, *cnode = NULL, *ret = NULL;
            if (IHTMLElement_QueryInterface(divEl, &kIID_IHTMLDOMNode, (void **)&pnode) == S_OK &&
                IHTMLElement_QueryInterface(childEl, &kIID_IHTMLDOMNode, (void **)&cnode) == S_OK) {
                IHTMLDOMNode_appendChild(pnode, cnode, &ret);
                if (ret) IHTMLDOMNode_Release(ret);
            }
            if (pnode) IHTMLDOMNode_Release(pnode);
            if (cnode) IHTMLDOMNode_Release(cnode);
            IHTMLElement_Release(childEl);
        }

        /* 2a. DomChildrenCollection: cNames=80 & ro_page */
        IHTMLDOMNode *dnode = NULL;
        if (IHTMLElement_QueryInterface(divEl, &kIID_IHTMLDOMNode, (void **)&dnode) == S_OK && dnode) {
            IDispatch *cnDisp = NULL;
            if (IHTMLDOMNode_get_childNodes(dnode, &cnDisp) == S_OK && cnDisp) {
                names80[0] = w_length;
                for (int i = 1; i < 80; i++) names80[i] = name120;
                memset(ids80, 0, sizeof(ids80));
                hr = IDispatch_GetIDsOfNames(cnDisp, &IID_NULL, names80, 80, 0, ids80);
                CHECK(hr == S_OK && ids80[0] == 1500 && ids80[79] == -1,
                      "DomChildrenCollection GetIDsOfNames(80, length) hr=0x%08lx id0=%ld id79=%ld",
                      (unsigned long)hr, (long)ids80[0], (long)ids80[79]);

                names80[0] = name120;
                hr = IDispatch_GetIDsOfNames(cnDisp, &IID_NULL, names80, 80, 0, ids80);
                CHECK(hr == DISP_E_UNKNOWNNAME && ids80[0] == -1,
                      "DomChildrenCollection GetIDsOfNames(80, 120-char) hr=0x%08lx", (unsigned long)hr);

                hr = IDispatch_GetIDsOfNames(cnDisp, &IID_NULL, names80, 1, 0, (DISPID *)ro_page);
                CHECK(hr == E_POINTER, "DomChildrenCollection GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
                IDispatch_Release(cnDisp);
            }

            /* 2b. DomAttrCollection: cNames=80 AND 120-char custom attribute (> 64-WCHAR cap!) */
            IDispatch *attrDisp = NULL;
            if (IHTMLDOMNode_get_attributes(dnode, &attrDisp) == S_OK && attrDisp) {
                names80[0] = name120;
                for (int i = 1; i < 80; i++) names80[i] = w_length;
                memset(ids80, 0, sizeof(ids80));
                hr = IDispatch_GetIDsOfNames(attrDisp, &IID_NULL, names80, 80, 0, ids80);
                CHECK(hr == S_OK && ids80[0] >= 0x200000 && ids80[79] == -1,
                      "DomAttrCollection GetIDsOfNames(80, 120-char attr) hr=0x%08lx id0=0x%lx id79=%ld",
                      (unsigned long)hr, (unsigned long)ids80[0], (long)ids80[79]);

                hr = IDispatch_GetIDsOfNames(attrDisp, &IID_NULL, names80, 1, 0, (DISPID *)ro_page);
                CHECK(hr == E_POINTER, "DomAttrCollection GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
                IDispatch_Release(attrDisp);
            }
            IHTMLDOMNode_Release(dnode);
        }

        /* 2c. DomAttr::DispExSub::GetDispID (H80-PRF-07 TT_NOSP removal check) */
        IHTMLDOMNode2 *dn2 = NULL;
        (void)dn2;
        IHTMLElement4 *el4 = NULL;
        if (IHTMLElement_QueryInterface(divEl, &IID_IHTMLElement4, (void **)&el4) == S_OK && el4) {
            IHTMLDOMAttribute *domAttr = NULL;
            if (IHTMLElement4_getAttributeNode(el4, battr, &domAttr) == S_OK && domAttr) {
                IDispatchEx *attrEx = NULL;
                if (IHTMLDOMAttribute_QueryInterface(domAttr, &IID_IDispatchEx, (void **)&attrEx) == S_OK && attrEx) {
                    BSTR bnm = SysAllocString(L"nodeValue");
                    DISPID adid = -1;
                    hr = IDispatchEx_GetDispID(attrEx, bnm, 0, &adid);
                    CHECK(hr == S_OK || hr == DISP_E_UNKNOWNNAME,
                          "DomAttr DispExSub::GetDispID hr=0x%08lx", (unsigned long)hr);
                    SysFreeString(bnm);
                    IDispatchEx_Release(attrEx);
                }
                IHTMLDOMAttribute_Release(domAttr);
            }
            IHTMLElement4_Release(el4);
        }

        /* 2d. DomElemCollection: cNames=80 & ro_page */
        IDispatch *allDisp = NULL;
        if (IHTMLElement_get_all(divEl, &allDisp) == S_OK && allDisp) {
            names80[0] = w_tags;
            for (int i = 1; i < 80; i++) names80[i] = name120;
            memset(ids80, 0, sizeof(ids80));
            hr = IDispatch_GetIDsOfNames(allDisp, &IID_NULL, names80, 80, 0, ids80);
            CHECK(hr == S_OK && ids80[0] == 1502 && ids80[79] == -1,
                  "DomElemCollection GetIDsOfNames(80, tags) hr=0x%08lx id0=%ld id79=%ld",
                  (unsigned long)hr, (long)ids80[0], (long)ids80[79]);

            hr = IDispatch_GetIDsOfNames(allDisp, &IID_NULL, names80, 1, 0, (DISPID *)ro_page);
            CHECK(hr == E_POINTER, "DomElemCollection GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
            IDispatch_Release(allDisp);
        }

        /* 3. mshtml_style.cpp: CurrentStyle GetIDsOfNames cNames=80 (> 64 cap) & ro_page */
        IHTMLElement2 *el2 = NULL;
        if (IHTMLElement_QueryInterface(divEl, &IID_IHTMLElement2, (void **)&el2) == S_OK && el2) {
            IHTMLCurrentStyle *cs = NULL;
            if (IHTMLElement2_get_currentStyle(el2, &cs) == S_OK && cs) {
                IDispatch *csDisp = NULL;
                if (IHTMLCurrentStyle_QueryInterface(cs, &IID_IDispatch, (void **)&csDisp) == S_OK && csDisp) {
                    for (int i = 0; i < 80; i++) { names80[i] = name120; ids80[i] = 77; }
                    hr = IDispatch_GetIDsOfNames(csDisp, &IID_NULL, names80, 80, 0, ids80);
                    CHECK(hr == DISP_E_UNKNOWNNAME && ids80[79] == -1,
                          "CurrentStyle GetIDsOfNames(80) hr=0x%08lx id79=%ld", (unsigned long)hr, (long)ids80[79]);

                    hr = IDispatch_GetIDsOfNames(csDisp, &IID_NULL, names80, 1, 0, (DISPID *)ro_page);
                    CHECK(hr == E_POINTER, "CurrentStyle GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
                    IDispatch_Release(csDisp);
                }
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(el2);
        }

        SysFreeString(battr);
        IHTMLElement_Release(divEl);
    }

    /* 2e. StaticNodeListObj (querySelectorAll): cNames=80 & ro_page */
    typedef struct IDocSel_T IDocSel_T;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(IDocSel_T *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(IDocSel_T *);
        ULONG   (WINAPI *Release)(IDocSel_T *);
        HRESULT (WINAPI *GetTypeInfoCount)(IDocSel_T *, UINT *);
        HRESULT (WINAPI *GetTypeInfo)(IDocSel_T *, UINT, LCID, ITypeInfo **);
        HRESULT (WINAPI *GetIDsOfNames)(IDocSel_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
        HRESULT (WINAPI *Invoke)(IDocSel_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
        HRESULT (WINAPI *querySelector)(IDocSel_T *, BSTR, IHTMLElement **);
        HRESULT (WINAPI *querySelectorAll)(IDocSel_T *, BSTR, IDispatch **);
    } IDocSelVtbl_T;
    struct IDocSel_T { IDocSelVtbl_T *lpVtbl; };

    IDocSel_T *dsel = NULL;
    if (IHTMLDocument2_QueryInterface(doc2, &kIID_IDocumentSelector, (void **)&dsel) == S_OK && dsel) {
        IDispatch *nlDisp = NULL;
        if (dsel->lpVtbl->querySelectorAll(dsel, bdiv, &nlDisp) == S_OK && nlDisp) {
            names80[0] = w_length;
            for (int i = 1; i < 80; i++) names80[i] = name120;
            memset(ids80, 0, sizeof(ids80));
            hr = IDispatch_GetIDsOfNames(nlDisp, &IID_NULL, names80, 80, 0, ids80);
            CHECK(hr == S_OK && ids80[0] == 1500 && ids80[79] == -1,
                  "StaticNodeListObj GetIDsOfNames(80, length) hr=0x%08lx id0=%ld id79=%ld",
                  (unsigned long)hr, (long)ids80[0], (long)ids80[79]);

            hr = IDispatch_GetIDsOfNames(nlDisp, &IID_NULL, names80, 1, 0, (DISPID *)ro_page);
            CHECK(hr == E_POINTER, "StaticNodeListObj GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
            IDispatch_Release(nlDisp);
        }
        dsel->lpVtbl->Release(dsel);
    }
    SysFreeString(bdiv);

    /* 4. mshtml_location.cpp: Storage GetIDsOfNames cNames=40 (> 32 cap) + LocDispExSub Invoke/InvokeEx */
    IHTMLWindow2 *win2 = NULL;
    if (IHTMLDocument2_get_parentWindow(doc2, &win2) == S_OK && win2) {
        /* localStorage via IHTMLWindow6 */
        typedef struct IWin6_T IWin6_T;
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(IWin6_T *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(IWin6_T *);
            ULONG   (WINAPI *Release)(IWin6_T *);
            HRESULT (WINAPI *GetTypeInfoCount)(IWin6_T *, UINT *);
            HRESULT (WINAPI *GetTypeInfo)(IWin6_T *, UINT, LCID, ITypeInfo **);
            HRESULT (WINAPI *GetIDsOfNames)(IWin6_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
            HRESULT (WINAPI *Invoke)(IWin6_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
            HRESULT (WINAPI *put_onhashchange)(IWin6_T *, VARIANT);
            HRESULT (WINAPI *get_onhashchange)(IWin6_T *, VARIANT *);
            HRESULT (WINAPI *get_maxConnectionsPerServer)(IWin6_T *, LONG *);
            HRESULT (WINAPI *postMessage)(IWin6_T *, BSTR, VARIANT);
            HRESULT (WINAPI *toStaticHTML)(IWin6_T *, BSTR, BSTR *);
            HRESULT (WINAPI *put_onmessage)(IWin6_T *, VARIANT);
            HRESULT (WINAPI *get_onmessage)(IWin6_T *, VARIANT *);
            HRESULT (WINAPI *msWriteProfilerMark)(IWin6_T *, BSTR);
            HRESULT (WINAPI *get_sessionStorage)(IWin6_T *, IDispatch **);
            HRESULT (WINAPI *get_localStorage)(IWin6_T *, IDispatch **);
        } IWin6Vtbl_T;
        struct IWin6_T { IWin6Vtbl_T *lpVtbl; };

        IWin6_T *win6 = NULL;
        if (IHTMLWindow2_QueryInterface(win2, &kIID_IHTMLWindow6, (void **)&win6) == S_OK && win6) {
            IDispatch *stor = NULL;
            if (win6->lpVtbl->get_localStorage(win6, &stor) == S_OK && stor) {
                for (int i = 0; i < 40; i++) { names80[i] = name120; ids80[i] = 88; }
                hr = IDispatch_GetIDsOfNames(stor, &IID_NULL, names80, 40, 0, ids80);
                CHECK(hr == DISP_E_UNKNOWNNAME && ids80[39] == -1,
                      "Storage GetIDsOfNames(40) hr=0x%08lx id39=%ld", (unsigned long)hr, (long)ids80[39]);

                hr = IDispatch_GetIDsOfNames(stor, &IID_NULL, names80, 1, 0, (DISPID *)ro_page);
                CHECK(hr == E_POINTER, "Storage GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
                IDispatch_Release(stor);
            }
            win6->lpVtbl->Release(win6);
        }

        /* Location LocDispExSub::Invoke / InvokeEx (H80-PRF-07) */
        IHTMLLocation *loc = NULL;
        if (IHTMLWindow2_get_location(win2, &loc) == S_OK && loc) {
            IDispatchEx *locEx = NULL;
            if (IHTMLLocation_QueryInterface(loc, &IID_IDispatchEx, (void **)&locEx) == S_OK && locEx) {
                DISPPARAMS dp = { NULL, NULL, 0, 0 };
                VARIANT res;
                VariantInit(&res);
                BSTR bhref = SysAllocString(L"href");
                DISPID ldid = -1;
                if (IDispatchEx_GetDispID(locEx, bhref, 0, &ldid) == S_OK) {
                    hr = IDispatchEx_Invoke(locEx, ldid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
                    CHECK(hr == S_OK && res.vt == VT_BSTR, "LocDispExSub::Invoke(href) hr=0x%08lx", (unsigned long)hr);
                    VariantClear(&res);

                    hr = IDispatchEx_InvokeEx(locEx, ldid, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
                    CHECK(hr == S_OK && res.vt == VT_BSTR, "LocDispExSub::InvokeEx(href) hr=0x%08lx", (unsigned long)hr);
                    VariantClear(&res);
                }
                SysFreeString(bhref);
                IDispatchEx_Release(locEx);
            }
            IHTMLLocation_Release(loc);
        }
        IHTMLWindow2_Release(win2);
    }

    IHTMLDocument2_Release(doc2);
}

static void test_opencl(void *na_page)
{
    HMODULE hcl = LoadLibraryA("opencl.dll");
    CHECK(hcl != NULL, "LoadLibrary(opencl.dll)");
    if (!hcl) return;
    void *(WINAPI *pGetExt)(const char *) = (void *)GetProcAddress(hcl, "clGetExtensionFunctionAddress");
    void *(WINAPI *pGetExtPlat)(void *, const char *) = (void *)GetProcAddress(hcl, "clGetExtensionFunctionAddressForPlatform");
    CHECK(pGetExt != NULL && pGetExtPlat != NULL, "OpenCL ext exports");
    if (pGetExt && pGetExtPlat) {
        CHECK(pGetExt("clIcdGetPlatformIDsKHR") != NULL, "clGetExtensionFunctionAddress(clIcdGetPlatformIDsKHR)");

        /* > 256-byte name must not fail due to cap (and must not crash) */
        char long_ext[320];
        memset(long_ext, 'a', 310);
        long_ext[310] = 0;
        CHECK(pGetExt(long_ext) == NULL, "clGetExtensionFunctionAddress(310-byte)");
        CHECK(pGetExt("") == NULL, "clGetExtensionFunctionAddress(empty)");
        CHECK(pGetExt(NULL) == NULL, "clGetExtensionFunctionAddress(NULL)");
        CHECK(pGetExt((const char *)na_page) == NULL, "clGetExtensionFunctionAddress(na_page)");

        CHECK(pGetExtPlat(NULL, long_ext) == NULL, "clGetExtensionFunctionAddressForPlatform(310-byte)");
        CHECK(pGetExtPlat(NULL, (const char *)na_page) == NULL, "clGetExtensionFunctionAddressForPlatform(na_page)");
    }
    FreeLibrary(hcl);
}

static void test_shell_ext_oleacc(void *ro_page, void *na_page)
{
    HMODULE hacc = LoadLibraryA("oleacc.dll");
    CHECK(hacc != NULL, "LoadLibrary(oleacc.dll)");
    if (!hacc) return;
    HRESULT (WINAPI *pProxyA)(HWND, const char *, LONG, REFIID, void **) =
        (void *)GetProcAddress(hacc, "CreateStdAccessibleProxyA");
    HRESULT (WINAPI *pProxyW)(HWND, const WCHAR *, LONG, REFIID, void **) =
        (void *)GetProcAddress(hacc, "CreateStdAccessibleProxyW");
    CHECK(pProxyA != NULL && pProxyW != NULL, "CreateStdAccessibleProxyA/W exports");
    if (!pProxyA || !pProxyW) { FreeLibrary(hacc); return; }

    static const GUID kIID_IAccessible = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    HWND hw = CreateWindowExA(0, "STATIC", "h80_acc", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowEx oleacc");
    if (hw) {
        /* > 256-char class name must succeed (previously rejected with E_INVALIDARG by 256 cap!) */
        char clsA[320];
        WCHAR clsW[320];
        for (int i = 0; i < 300; i++) { clsA[i] = 'C'; clsW[i] = L'C'; }
        clsA[300] = 0;
        clsW[300] = 0;

        IUnknown *u = NULL;
        HRESULT hr = pProxyA(hw, clsA, (LONG)0xFFFFFFFCu /* OBJID_CLIENT */, &kIID_IAccessible, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "CreateStdAccessibleProxyA(300-char) hr=0x%08lx", (unsigned long)hr);
        if (u) IUnknown_Release(u);

        u = NULL;
        hr = pProxyW(hw, clsW, (LONG)0xFFFFFFFCu, &kIID_IAccessible, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "CreateStdAccessibleProxyW(300-char) hr=0x%08lx", (unsigned long)hr);
        if (u) IUnknown_Release(u);

        /* Bad pointers must fail cleanly */
        hr = pProxyA(hw, clsA, (LONG)0xFFFFFFFCu, &kIID_IAccessible, (void **)ro_page);
        CHECK(hr == E_INVALIDARG, "CreateStdAccessibleProxyA(ro_page) hr=0x%08lx", (unsigned long)hr);
        hr = pProxyW(hw, clsW, (LONG)0xFFFFFFFCu, &kIID_IAccessible, (void **)ro_page);
        CHECK(hr == E_INVALIDARG, "CreateStdAccessibleProxyW(ro_page) hr=0x%08lx", (unsigned long)hr);
        u = (IUnknown *)(uintptr_t)0x1234;
        hr = pProxyA(hw, (const char *)na_page, (LONG)0xFFFFFFFCu, &kIID_IAccessible, (void **)&u);
        CHECK(hr == E_INVALIDARG && u == NULL, "CreateStdAccessibleProxyA(na_page cls) hr=0x%08lx", (unsigned long)hr);
        u = (IUnknown *)(uintptr_t)0x1234;
        hr = pProxyW(hw, (const WCHAR *)na_page, (LONG)0xFFFFFFFCu, &kIID_IAccessible, (void **)&u);
        CHECK(hr == E_INVALIDARG && u == NULL, "CreateStdAccessibleProxyW(na_page cls) hr=0x%08lx", (unsigned long)hr);

        DestroyWindow(hw);
    }
    FreeLibrary(hacc);
}

static void test_av06_and_prf07(void *ro_page, void *na_page)
{
    /* file_path.cpp: SetCurrentDirectoryW(NULL) -> ERROR_INVALID_PARAMETER, valid round-trip */
    SetLastError(0);
    CHECK(SetCurrentDirectoryW(NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetCurrentDirectoryW(NULL) gle=%lu", (unsigned long)GetLastError());
    WCHAR cwd[MAX_PATH];
    DWORD cl = GetCurrentDirectoryW(MAX_PATH, cwd);
    CHECK(cl > 0 && SetCurrentDirectoryW(cwd) == TRUE, "SetCurrentDirectoryW(cwd) round-trip");

    /* msvcrt_io.cpp: fopen / _fdopen sanity */
    int pfd[2] = { -1, -1 };
    if (_pipe(pfd, 256, _O_BINARY) == 0) {
        FILE *fp = _fdopen(pfd[0], "rb");
        CHECK(fp != NULL, "_fdopen(pipe_r, rb)");
        if (fp) fclose(fp); else _close(pfd[0]);
        _close(pfd[1]);
    }
    FILE *nf = fopen("Z:\\nonexistent_h80_p1_av2_file_xyz", "rb");
    CHECK(nf == NULL && errno != 0, "fopen nonexistent errno=%d", errno);

    /* p3_kernel_sat.cpp: OpenVirtualDisk fault-safe peek/poke */
    HMODULE hvd = LoadLibraryA("virtdisk.dll");
    if (hvd) {
        typedef struct { ULONG DeviceId; GUID VendorId; } VST_;
        DWORD (WINAPI *pOpenVd)(VST_ *, const WCHAR *, DWORD, DWORD, void *, HANDLE *) =
            (void *)GetProcAddress(hvd, "OpenVirtualDisk");
        CHECK(pOpenVd != NULL, "OpenVirtualDisk export");
        if (pOpenVd) {
            VST_ vt = { 2, {0} };
            HANDLE h = NULL;
            CHECK(pOpenVd((VST_ *)na_page, L"C:\\no_such.vhd", 0, 0, NULL, &h) == ERROR_INVALID_PARAMETER,
                  "OpenVirtualDisk(na_page vtype)");
            CHECK(pOpenVd(&vt, L"C:\\no_such.vhd", 0, 0, NULL, (HANDLE *)ro_page) == ERROR_INVALID_PARAMETER,
                  "OpenVirtualDisk(ro_page handle)");
            h = (HANDLE)(uintptr_t)0x1234;
            DWORD rc = pOpenVd(&vt, L"C:\\nonexistent_h80_disk_xyz.vhd", 0, 0, NULL, &h);
            CHECK(rc == ERROR_FILE_NOT_FOUND && h == INVALID_HANDLE_VALUE,
                  "OpenVirtualDisk(nonexistent) rc=%lu h=%p", (unsigned long)rc, h);
        }
        FreeLibrary(hvd);
    }

    /* shlwapi_path.cpp (H80-PRF-07): PathIsRootA / PathIsRootW split */
    CHECK(PathIsRootA("C:\\") == TRUE, "PathIsRootA(C:\\)");
    CHECK(PathIsRootA("C:\\foo") == FALSE, "PathIsRootA(C:\\foo)");
    CHECK(PathIsRootA("\\\\srv\\shr") == TRUE, "PathIsRootA(\\\\srv\\shr)");
    CHECK(PathIsRootA(NULL) == FALSE, "PathIsRootA(NULL)");
    CHECK(PathIsRootW(L"C:\\") == TRUE, "PathIsRootW(C:\\)");
    CHECK(PathIsRootW(L"C:\\foo") == FALSE, "PathIsRootW(C:\\foo)");
    CHECK(PathIsRootW(L"\\\\srv\\shr") == TRUE, "PathIsRootW(\\\\srv\\shr)");
    CHECK(PathIsRootW(NULL) == FALSE, "PathIsRootW(NULL)");

    /* p2_web_mshtml_classes.cpp (H80-PRF-07): PersistentZoneIdentifier PersistFileSub::QueryInterface */
    static const GUID kCLSID_PZI = { 0x0968E258, 0x16C7, 0x4DBA, { 0xAA, 0x86, 0x46, 0x2D, 0xD6, 0x1E, 0x31, 0xA3 } };
    static const GUID kIID_IPersistFile = { 0x0000010B, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID kIID_IZoneId = { 0xCD45F185, 0x1B21, 0x48E2, { 0x96, 0x7B, 0xEA, 0xD7, 0x43, 0xA8, 0x91, 0x4E } };
    IUnknown *pf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_PZI, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistFile, (void **)&pf);
    CHECK(hr == S_OK && pf != NULL, "CoCreateInstance(PZI, IPersistFile) hr=0x%08lx", (unsigned long)hr);
    if (pf) {
        IUnknown *zi = NULL;
        hr = IUnknown_QueryInterface(pf, &kIID_IZoneId, (void **)&zi);
        CHECK(hr == S_OK && zi != NULL, "PersistFileSub::QI(IZoneIdentifier) hr=0x%08lx", (unsigned long)hr);
        if (zi) IUnknown_Release(zi);
        IUnknown_Release(pf);
    }

    /* winrt_classes_ext.cpp (H80-PRF-07): PropertySet IInspectable::GetIids */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        HRESULT (WINAPI *pCreateStr)(const WCHAR *, UINT32, void **) =
            (void *)GetProcAddress(hcb, "WindowsCreateString");
        HRESULT (WINAPI *pDeleteStr)(void *) =
            (void *)GetProcAddress(hcb, "WindowsDeleteString");
        HRESULT (WINAPI *pRoActivate)(void *, void **) =
            (void *)GetProcAddress(hcb, "RoActivateInstance");
        if (pCreateStr && pDeleteStr && pRoActivate) {
            typedef struct IInsp_T IInsp_T;
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(IInsp_T *, REFIID, void **);
                ULONG   (WINAPI *AddRef)(IInsp_T *);
                ULONG   (WINAPI *Release)(IInsp_T *);
                HRESULT (WINAPI *GetIids)(IInsp_T *, ULONG *, GUID **);
            } IInspVtbl_T;
            struct IInsp_T { IInspVtbl_T *lpVtbl; };

            const WCHAR *cname = L"Windows.Foundation.Collections.PropertySet";
            void *hs = NULL;
            if (pCreateStr(cname, (UINT32)wcslen(cname), &hs) == S_OK && hs) {
                IInsp_T *ins = NULL;
                hr = pRoActivate(hs, (void **)&ins);
                CHECK(hr == S_OK && ins != NULL, "RoActivateInstance(PropertySet) hr=0x%08lx", (unsigned long)hr);
                if (ins) {
                    ULONG cnt = 0;
                    GUID *iids = NULL;
                    hr = ins->lpVtbl->GetIids(ins, &cnt, &iids);
                    CHECK(hr == S_OK && cnt >= 3 && iids != NULL,
                          "PropertySet::GetIids hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
                    if (iids) CoTaskMemFree(iids);
                    ins->lpVtbl->Release(ins);
                }
                pDeleteStr(hs);
            }
        }
        FreeLibrary(hcb);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");

    test_urlmon(ro_page, na_page);
    test_user32_comp_attr(na_page);
    test_listview();
    test_wininet_cookies(ro_page);
    test_mshtml(ro_page);
    test_opencl(na_page);
    test_shell_ext_oleacc(ro_page, na_page);
    test_av06_and_prf07(ro_page, na_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H80_P1_AV2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H80_P1_AV2_1440 OK\n");
    return 0;
}
